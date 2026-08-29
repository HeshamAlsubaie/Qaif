"""DB-free unit tests for the promote route's INVESTIGATOR identity (R10), separate from the R6
AI-review approver.

The successful-promotion behaviour needs a real Postgres (see ``test_promote_integration.py``); what
is proven here — without a database — is the identity RESOLUTION: :func:`_resolve_promoter`'s
order/branches, and that a promotion with no resolvable promoter is a clean, promote-specific 422
that does NOT borrow (or depend on) the AI-review approver knob.
"""

from __future__ import annotations

import pytest

from modules.api.config import ApiConfig
from modules.api.errors import PromoterRequiredError
from modules.api.routes import _resolve_promoter
from modules.api.tests.support import build_rows, make_client


def test_resolve_promoter_prefers_the_request_field() -> None:
    """The explicit body field wins over the header and the configured default."""
    config = ApiConfig(promoter_identity="config.promoter")
    assert _resolve_promoter("body.investigator", "header.actor", config) == "body.investigator"


def test_resolve_promoter_uses_the_header_when_no_field() -> None:
    """The ``x-qaif-actor`` header is the stand-in when no body field is supplied."""
    config = ApiConfig(promoter_identity="config.promoter")
    assert _resolve_promoter(None, "header.actor", config) == "header.actor"


def test_resolve_promoter_falls_back_to_configured_identity() -> None:
    """With neither field nor header, the API_PROMOTER_IDENTITY default attributes the promotion."""
    config = ApiConfig(promoter_identity="config.promoter")
    assert _resolve_promoter(None, None, config) == "config.promoter"


def test_resolve_promoter_ignores_blank_values() -> None:
    """Whitespace-only field/header are treated as absent (never a blank actor)."""
    config = ApiConfig(promoter_identity="config.promoter")
    assert _resolve_promoter("   ", "  ", config) == "config.promoter"


def test_resolve_promoter_does_not_use_the_approver_knob() -> None:
    """An approver is configured but NO promoter: resolution must FAIL, never borrow the approver.

    This is the whole point of the split — promotion is the investigator opening a case, not a human
    approving an AI claim, so the AI-review approver identity is unrelated to it."""
    config = ApiConfig(approver_identity="the.approver")  # promoter_identity left unset
    with pytest.raises(PromoterRequiredError) as exc:
        _resolve_promoter(None, None, config)
    message = str(exc.value)
    assert "attributable to an investigator" in message
    assert "promoter" in message


def test_promote_route_without_promoter_is_422_not_the_approver_error() -> None:
    """End-to-end through the route: an approver IS configured (make_client's default) but no
    promoter is supplied → a clean promote-specific 422, NOT the approver message, and reaching this
    422 does not depend on API_APPROVER_IDENTITY being the source of the identity."""
    case, rows = build_rows()
    client, _, writer = make_client(case=case, rows=rows)  # default config sets approver_identity
    resp = client.post(
        "/cases/promote",
        json={
            "indicator": "unattributed.example",
            "detected_type": "domain",
            "lookup_results": [],
            "lookup_performed_at": "2026-08-29T09:15:00+00:00",
            "target": {"mode": "new", "title": "no promoter"},
        },
    )
    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert "attributable to an investigator" in detail
    assert "approver" not in detail.lower()
    # The write session never committed — resolution failed before any promotion work.
    assert writer.committed == 0
