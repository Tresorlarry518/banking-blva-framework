"""The FastAPI application.

Endpoints (all under the interactive docs at /docs and /redoc):

  GET  /health            — liveness probe
  GET  /rules             — list the business rules (metadata + current policy)
  GET  /config            — the active rule configuration
  PUT  /config            — replace the rule configuration (enable flags + params)
  POST /assess            — run an assessment against a target bank
  GET  /findings          — the most recent assessment result
  POST /retest            — re-run the most recent assessment
  GET  /test-cases        — the 16 hand-written cases mapped onto the rules

The engine degrades gracefully: if no database URL is supplied, state is verified
through the bank's own API instead of PostgreSQL, so the API is fully usable
(and screenshot-able) with zero database setup.
"""
from __future__ import annotations

import ipaddress
import os
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")

from ..rules.config import RulesConfig
from ..rules.engine import RulesEngine
from ..rules.rules import ALL_RULES

API_VERSION = "1.0.0"


# --------------------------------------------------------------------------- #
# Request / response models (these drive the Swagger "Try it out" forms)
# --------------------------------------------------------------------------- #
class RuleParam(BaseModel):
    rule_id: str = Field(..., examples=["BR-003"])
    name: str
    description: str
    category: str
    severity: str
    enabled: bool
    params: Dict[str, Any]
    references: List[str]
    remediation: str
    mapped_test_cases: List[str]


class ConfigModel(BaseModel):
    currency: str = Field("FCFA", examples=["FCFA"])
    race_threads: int = Field(12, ge=1, le=64)
    rules: Dict[str, Dict[str, Any]] = Field(
        default_factory=dict,
        examples=[{"BR-003": {"enabled": True, "transfer_limit": 500000}}],
    )


class AssessRequest(BaseModel):
    url: str = Field("http://127.0.0.1:5000",
                     description="Base URL of the target bank.",
                     examples=["http://127.0.0.1:5000"])
    db_url: Optional[str] = Field(
        None,
        description="Optional PostgreSQL URL for ground-truth state verification. "
                    "If omitted, state is verified through the bank's API.",
        examples=["postgresql://postgres:postgres@127.0.0.1:5432/vulnerable_bank"],
    )
    only: Optional[List[str]] = Field(
        None, description="Run only these rule ids.", examples=[["BR-003", "BR-007"]])
    allow_external: bool = Field(
        False, description="Permit a non-local target (authorised use only).")
    trials: int = Field(
        1, ge=1, le=50,
        description="Repeat each rule N times with fresh accounts and new "
                    "transactions (1-50). Each rule then reports 'violated in "
                    "N of N trials' for stronger, reproducible evidence.",
        examples=[10])
    config: Optional[ConfigModel] = Field(
        None, description="Override the active configuration for this run only.")


class ScenarioOut(BaseModel):
    scenario_name: str
    expectation: str
    http_status: Optional[int] = None
    http_accepted: Optional[bool] = None
    state_changed: Optional[bool] = None
    passed: bool
    evidence: List[str] = []
    error: Optional[str] = None


class RuleResultOut(BaseModel):
    rule_id: str
    name: str
    description: str
    category: str
    severity: str
    verdict: str
    params: Dict[str, Any] = {}
    remediation: str = ""
    mapped_test_cases: List[str] = []
    references: List[Dict[str, str]] = []
    duration_s: float = 0.0
    trials: int = 1
    trials_violated: int = 0
    trials_enforced: int = 0
    trials_inconclusive: int = 0
    scenarios: List[ScenarioOut] = []


class AssessResponse(BaseModel):
    target: str
    state_oracle: str
    started_at: str
    trials: int = 1
    summary: Dict[str, int]
    rules: List[RuleResultOut]


# --------------------------------------------------------------------------- #
# Application state (single-process demo store for the last assessment)
# --------------------------------------------------------------------------- #
class _State:
    def __init__(self) -> None:
        self.config = RulesConfig.load()  # built-in defaults
        self.last_result: Optional[Dict[str, Any]] = None
        self.last_request: Optional[AssessRequest] = None
        self.lock = Lock()


def _assert_local(url: str, allow_external: bool) -> None:
    host = urlparse(url).hostname or ""
    if allow_external:
        return
    ok = host == "localhost"
    try:
        ip = ipaddress.ip_address(host)
        ok = ok or ip.is_loopback or ip.is_private
    except ValueError:
        pass
    if not ok:
        raise HTTPException(
            status_code=400,
            detail=f"Refusing to target non-local host '{host}'. "
                   f"Set allow_external=true only for an authorised target.",
        )


def _rule_metadata(cfg: RulesConfig) -> List[RuleParam]:
    out: List[RuleParam] = []
    for cls in ALL_RULES:
        rid = cls.rule_id
        out.append(RuleParam(
            rule_id=rid,
            name=cls.name,
            description=cls.description,
            category=cls.category,
            severity=cls.severity.name,
            enabled=cfg.enabled(rid),
            params=cfg.rule(rid),
            references=[str(r) for r in cls.references],
            remediation=cls.remediation,
            mapped_test_cases=list(cls.mapped_test_cases),
        ))
    return out


# The 16 hand-written cases, mapped onto rules (traceability for the report).
_TEST_CASE_MAP = [
    {"id": "T-TRANSFER-001", "title": "Negative-amount transfer", "rule": "BR-007"},
    {"id": "T-TRANSFER-002", "title": "Zero-amount transfer", "rule": "BR-007"},
    {"id": "T-TRANSFER-003", "title": "Overdraft via race condition (TOCTOU)", "rule": "BR-002"},
    {"id": "T-TRANSFER-004", "title": "Transfer to non-existent account", "rule": "BR-007"},
    {"id": "T-TRANSFER-005", "title": "Double-spend / replayed transfer", "rule": "BR-004"},
    {"id": "T-AUTHZ-001", "title": "Unauthenticated balance read (BOLA)", "rule": "BR-001/BR-005"},
    {"id": "T-AUTHZ-002", "title": "Cross-user card freeze (BOLA)", "rule": "BR-001/BR-006"},
    {"id": "T-CARD-001", "title": "Card-balance mass assignment", "rule": "BR-007"},
    {"id": "T-CARD-002", "title": "Exchange-rate funding tampering", "rule": "BR-007"},
    {"id": "T-LOAN-001", "title": "Loan re-approval inflation", "rule": "BR-007"},
    {"id": "T-LOAN-002", "title": "Loan input validation (control)", "rule": "BR-007"},
    {"id": "T-MERCH-001", "title": "Negative merchant charge", "rule": "BR-007"},
    {"id": "T-MERCH-002", "title": "Duplicate charge (no idempotency)", "rule": "BR-004"},
    {"id": "T-MERCH-003", "title": "Card overspend via concurrent charges", "rule": "BR-002"},
    {"id": "T-BILL-001", "title": "Negative bill payment", "rule": "BR-007"},
    {"id": "T-BILL-002", "title": "Bill payment with another user's card (BOLA)", "rule": "BR-006"},
]


# --------------------------------------------------------------------------- #
# App factory
# --------------------------------------------------------------------------- #
def create_app() -> FastAPI:
    state = _State()
    # Self-host the OpenAPI docs assets so /docs and /redoc work OFFLINE
    # (FastAPI's default pulls them from a CDN, which may be blocked).
    have_static = os.path.isdir(_STATIC_DIR)
    app = FastAPI(
        title="Business Logic Vulnerability Assessment Framework — API",
        description=(
            "HTTP API over the configurable Business Rules Engine (BR-001..BR-007). "
            "Use the endpoints below to inspect and edit the business rules, run an "
            "assessment against a target online-banking application, and read the "
            "findings. Each rule is checked with auto-generated valid and invalid "
            "scenarios, and every verdict is based on both the HTTP response and the "
            "resulting account/database state."
        ),
        version=API_VERSION,
        # Disable the built-in CDN-backed docs; we serve our own below.
        docs_url=None if have_static else "/docs",
        redoc_url=None if have_static else "/redoc",
    )
    app.add_middleware(
        CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
    )

    if have_static:
        app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")

        @app.get("/docs", include_in_schema=False)
        def swagger_ui():
            return get_swagger_ui_html(
                openapi_url=app.openapi_url,
                title=f"{app.title} — Swagger UI",
                swagger_js_url="/static/swagger-ui-bundle.js",
                swagger_css_url="/static/swagger-ui.css",
            )

        @app.get("/redoc", include_in_schema=False)
        def redoc_ui():
            return get_redoc_html(
                openapi_url=app.openapi_url,
                title=f"{app.title} — ReDoc",
                redoc_js_url="/static/redoc.standalone.js",
            )

    @app.get("/health", tags=["meta"], summary="Liveness probe")
    def health() -> Dict[str, Any]:
        return {"status": "ok", "service": "bltf-api", "version": API_VERSION,
                "time": datetime.now(timezone.utc).isoformat()}

    @app.get("/rules", response_model=List[RuleParam], tags=["rules"],
             summary="List the business rules and current policy")
    def list_rules() -> List[RuleParam]:
        return _rule_metadata(state.config)

    @app.get("/config", response_model=ConfigModel, tags=["rules"],
             summary="Get the active rule configuration")
    def get_config() -> ConfigModel:
        return ConfigModel(currency=state.config.currency,
                           race_threads=state.config.race_threads,
                           rules=state.config.rules)

    @app.put("/config", response_model=ConfigModel, tags=["rules"],
             summary="Replace the rule configuration (enable flags + parameters)")
    def put_config(cfg: ConfigModel) -> ConfigModel:
        with state.lock:
            state.config = RulesConfig(currency=cfg.currency,
                                       race_threads=cfg.race_threads,
                                       rules=cfg.rules,
                                       source_path="(edited via API)")
        return get_config()

    @app.get("/test-cases", tags=["rules"],
             summary="The 16 hand-written test cases mapped onto the rules")
    def test_cases() -> Dict[str, Any]:
        return {"count": len(_TEST_CASE_MAP), "test_cases": _TEST_CASE_MAP}

    @app.post("/assess", response_model=AssessResponse, tags=["assessment"],
              summary="Run an assessment against a target bank")
    def assess(req: AssessRequest) -> AssessResponse:
        _assert_local(req.url, req.allow_external)
        cfg = state.config
        if req.config is not None:
            cfg = RulesConfig(currency=req.config.currency,
                              race_threads=req.config.race_threads,
                              rules=req.config.rules,
                              source_path="(per-request override)")
        engine = RulesEngine(req.url, cfg, db_url=req.db_url)
        try:
            results = engine.run(only=req.only, trials=req.trials)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(status_code=502,
                                detail=f"Assessment failed: {e}") from e
        payload = {
            "target": req.url,
            "state_oracle": "database" if req.db_url else "api",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "trials": req.trials,
            "summary": engine.summary(results),
            "rules": [r.to_dict() for r in results],
        }
        from ..core.cvss import enrich_result
        enrich_result(payload)  # add a CVSS v3.1 base score to each rule
        with state.lock:
            state.last_result = payload
            state.last_request = req
        return AssessResponse(**payload)

    @app.get("/findings", response_model=AssessResponse, tags=["assessment"],
             summary="The most recent assessment result")
    def findings() -> AssessResponse:
        if state.last_result is None:
            raise HTTPException(status_code=404,
                                detail="No assessment has been run yet. POST /assess first.")
        return AssessResponse(**state.last_result)

    @app.post("/retest", response_model=AssessResponse, tags=["assessment"],
              summary="Re-run the most recent assessment")
    def retest() -> AssessResponse:
        if state.last_request is None:
            raise HTTPException(status_code=404,
                                detail="No previous assessment to retest. POST /assess first.")
        return assess(state.last_request)

    @app.get("/report.pdf", tags=["assessment"],
             summary="Download the most recent assessment result as a PDF report")
    def report_pdf() -> Response:
        if state.last_result is None:
            raise HTTPException(status_code=404,
                                detail="No assessment has been run yet. POST /assess first.")
        try:
            from ..reporting import build_pdf
        except Exception as exc:  # reportlab not installed
            raise HTTPException(
                status_code=503,
                detail=f"PDF reporting is unavailable: {exc}. Install it with 'pip install reportlab'.")
        pdf = build_pdf(state.last_result)
        return Response(
            content=pdf,
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="assessment_report.pdf"'},
        )

    return app


app = create_app()
