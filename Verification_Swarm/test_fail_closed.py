# © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
# SPDX-License-Identifier: Apache-2.0

"""
H-15 — Verification Swarm must authenticate callers and FAIL CLOSED.

Pure-logic tests (no FastAPI / LangGraph / OpenAI needed) plus HTTP-level
tests that run automatically when FastAPI + httpx are installed.

Run: cd Verification_Swarm && python3 -m pytest test_fail_closed.py -v
"""

import pytest

import fail_closed as fc

SECRET = "swarm-test-secret-0123456789"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for var in ("SWARM_API_KEY", "GATEWAY_INTERNAL_KEY", "CICADA_INTERNAL_KEY",
                "CICADA_DEV_MODE", "CICADA_SWARM_THRESHOLD"):
        monkeypatch.delenv(var, raising=False)


# ── Authentication ───────────────────────────────────────────────────────────

class TestAuthorize:
    def test_valid_gateway_secret(self, monkeypatch):
        monkeypatch.setenv("GATEWAY_INTERNAL_KEY", SECRET)
        assert fc.authorize(fc.extract_credentials(SECRET, None)) == 200

    def test_valid_bearer_token(self, monkeypatch):
        monkeypatch.setenv("SWARM_API_KEY", SECRET)
        assert fc.authorize(fc.extract_credentials(None, f"Bearer {SECRET}")) == 200

    def test_wrong_or_missing_credentials_rejected(self, monkeypatch):
        monkeypatch.setenv("GATEWAY_INTERNAL_KEY", SECRET)
        assert fc.authorize(fc.extract_credentials("nope", None)) == 401
        assert fc.authorize(fc.extract_credentials(None, "Bearer nope")) == 401
        assert fc.authorize(fc.extract_credentials(None, None)) == 401
        assert fc.authorize(fc.extract_credentials("", "Basic abc")) == 401

    def test_fails_closed_when_no_secret_configured(self):
        assert fc.authorize(fc.extract_credentials("anything", None)) == 503
        assert fc.authorize([]) == 503

    def test_explicit_dev_mode_allows_without_secret(self, monkeypatch):
        monkeypatch.setenv("CICADA_DEV_MODE", "true")
        assert fc.authorize([]) == 200

    def test_dev_mode_does_not_bypass_a_configured_secret(self, monkeypatch):
        monkeypatch.setenv("CICADA_DEV_MODE", "true")
        monkeypatch.setenv("GATEWAY_INTERNAL_KEY", SECRET)
        assert fc.authorize([]) == 401
        assert fc.authorize(["wrong"]) == 401

    def test_dev_mode_must_be_exactly_true(self, monkeypatch):
        monkeypatch.setenv("CICADA_DEV_MODE", "1")
        assert fc.authorize([]) == 503


# ── Verdict sanitisation (fail closed) ──────────────────────────────────────

class TestSanitizeSwarmResult:
    def good(self, **over):
        r = {"verdict": "ALLOW", "composite_confidence_score": 0.9, "reasons": ["ok"], "scores": {"a": 0.9}}
        r.update(over)
        return r

    def test_valid_allow_passes_through(self):
        verdict, score, reasons, scores = fc.sanitize_swarm_result(self.good())
        assert verdict == "ALLOW" and score == 0.9

    def test_llm_errors_force_block_even_with_high_score(self):
        verdict, *_ = fc.sanitize_swarm_result(self.good(llm_errors=["adversarial: API timeout"]))
        assert verdict == "BLOCK"

    @pytest.mark.parametrize("bad", [None, [], "ALLOW", 1, object()])
    def test_non_dict_result_blocks(self, bad):
        verdict, score, *_ = fc.sanitize_swarm_result(bad)
        assert verdict == "BLOCK" and score == 0.0

    @pytest.mark.parametrize("bad_score", [None, "0.9", True, float("nan"), -0.1, 1.5, [0.9]])
    def test_malformed_score_blocks(self, bad_score):
        verdict, score, *_ = fc.sanitize_swarm_result(self.good(composite_confidence_score=bad_score))
        assert verdict == "BLOCK" and score == 0.0

    @pytest.mark.parametrize("bad_verdict", [None, "", "allow", "APPROVE", "HOLD", True, 1])
    def test_unknown_verdict_blocks(self, bad_verdict):
        verdict, *_ = fc.sanitize_swarm_result(self.good(verdict=bad_verdict))
        assert verdict == "BLOCK"

    def test_allow_below_threshold_blocks(self):
        verdict, *_ = fc.sanitize_swarm_result(self.good(composite_confidence_score=0.59))
        assert verdict == "BLOCK"

    def test_threshold_env_respected(self, monkeypatch):
        monkeypatch.setenv("CICADA_SWARM_THRESHOLD", "0.95")
        verdict, *_ = fc.sanitize_swarm_result(self.good(composite_confidence_score=0.9))
        assert verdict == "BLOCK"

    def test_malformed_reasons_and_scores_are_normalised(self):
        verdict, _, reasons, scores = fc.sanitize_swarm_result(self.good(reasons="oops", scores=[1, 2]))
        assert verdict == "ALLOW" and reasons == ["oops"] and scores == {}


# ── HTTP-level tests (require fastapi + httpx + langgraph + openai) ─────────

def _load_client(monkeypatch):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    pytest.importorskip("langgraph")
    pytest.importorskip("openai")
    pytest.importorskip("psycopg2")
    pytest.importorskip("cryptography")
    from fastapi.testclient import TestClient
    import server
    return server, TestClient(server.app)


VALID_REQ = {
    "tenant_id": "t-1", "agent_id": "a-1", "agent_name": "n", "description": "d",
    "declared_purpose": "p", "owner_name": "o", "expected_velocity": 10,
    "monthly_budget_usd": 100.0, "business_unit": "bu",
    "scopes": ["proxy:read"], "tools": [{"name": "t"}],
}


class TestVerifyEndpoint:
    def test_requires_authentication(self, monkeypatch):
        server, client = _load_client(monkeypatch)
        monkeypatch.setenv("GATEWAY_INTERNAL_KEY", SECRET)
        assert client.post("/verify", json=VALID_REQ).status_code == 401
        assert client.post("/verify", json=VALID_REQ, headers={"X-Gateway-Secret": "bad"}).status_code == 401
        assert client.get("/rate-limits/t-1").status_code == 401
        assert client.get("/health").status_code == 200  # health stays open

    def test_fails_closed_without_configured_secret(self, monkeypatch):
        server, client = _load_client(monkeypatch)
        assert client.post("/verify", json=VALID_REQ).status_code == 503

    def test_byok_error_is_block_not_allow(self, monkeypatch):
        server, client = _load_client(monkeypatch)
        monkeypatch.setenv("GATEWAY_INTERNAL_KEY", SECRET)

        def boom(_tenant):
            raise RuntimeError("no key / db down")

        monkeypatch.setattr(server, "get_tenant_openai_client", boom)
        resp = client.post("/verify", json=VALID_REQ, headers={"X-Gateway-Secret": SECRET})
        assert resp.status_code == 200
        body = resp.json()
        assert body["verdict"] == "BLOCK"
        assert body["composite_confidence_score"] == 0.0

    def test_llm_errors_from_swarm_are_block(self, monkeypatch):
        server, client = _load_client(monkeypatch)
        monkeypatch.setenv("GATEWAY_INTERNAL_KEY", SECRET)
        monkeypatch.setattr(server, "get_tenant_openai_client", lambda _t: object())
        monkeypatch.setattr(server, "run_verification_cycle", lambda **_: {
            "verdict": "ALLOW", "composite_confidence_score": 0.99, "reasons": [], "scores": {},
            "llm_errors": ["adversarial: timeout"],
        })
        body = client.post("/verify", json=VALID_REQ, headers={"X-Gateway-Secret": SECRET}).json()
        assert body["verdict"] == "BLOCK"

    def test_malformed_swarm_result_is_block(self, monkeypatch):
        server, client = _load_client(monkeypatch)
        monkeypatch.setenv("GATEWAY_INTERNAL_KEY", SECRET)
        monkeypatch.setattr(server, "get_tenant_openai_client", lambda _t: object())
        monkeypatch.setattr(server, "run_verification_cycle", lambda **_: {"verdict": "ALLOW"})
        body = client.post("/verify", json=VALID_REQ, headers={"X-Gateway-Secret": SECRET}).json()
        assert body["verdict"] == "BLOCK"

    def test_swarm_exception_is_block(self, monkeypatch):
        server, client = _load_client(monkeypatch)
        monkeypatch.setenv("GATEWAY_INTERNAL_KEY", SECRET)
        monkeypatch.setattr(server, "get_tenant_openai_client", lambda _t: object())

        def explode(**_):
            raise TimeoutError("LLM timeout")

        monkeypatch.setattr(server, "run_verification_cycle", explode)
        body = client.post("/verify", json=VALID_REQ, headers={"X-Gateway-Secret": SECRET}).json()
        assert body["verdict"] == "BLOCK"

    def test_clean_swarm_allow_is_preserved(self, monkeypatch):
        server, client = _load_client(monkeypatch)
        monkeypatch.setenv("GATEWAY_INTERNAL_KEY", SECRET)
        monkeypatch.setattr(server, "get_tenant_openai_client", lambda _t: object())
        monkeypatch.setattr(server, "run_verification_cycle", lambda **_: {
            "verdict": "ALLOW", "composite_confidence_score": 0.9, "reasons": ["fine"], "scores": {},
        })
        body = client.post("/verify", json=VALID_REQ, headers={"Authorization": f"Bearer {SECRET}"}).json()
        assert body["verdict"] == "ALLOW"
