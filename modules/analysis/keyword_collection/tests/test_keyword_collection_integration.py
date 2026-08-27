"""Real-API integration tests for the keyword-collection fan-out, co-located under the module.

These are deliberately co-located so ``pytest modules/analysis/keyword_collection -m integration``
collects and runs them (the module-scoped command), while ``pytest -m integration`` still collects
them globally via ``testpaths`` in ``pyproject.toml``. Each fans a REAL keyword out live across the
three keyword-searchable connectors — Ransomware.live (keyless static mirror), OTX
``/search/pulses`` (needs ``OTX_API_KEY``), and MalwareBazaar ``get_siginfo`` (needs
``MALWAREBAZAAR_API_KEY``) — and is deselected by default (``-m 'not integration'``), so a normal
``make test`` run never touches the network.

They skip (never fail) when every source is unreachable / unauthorized — so a checkout without
secrets (or a sandbox with blocked egress) stays green, while a run with real keys and open egress
exercises the live fan-out. The keyword is a well-known PUBLIC ransomware group name (``lockbit`` by
default, overridable via ``KEYWORD_COLLECTION_IT_KEYWORD``).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from core.evidence.view import EvidenceView
from modules.analysis.crypto.errors import DataSourceError
from modules.analysis.keyword_collection import KeywordCollectionConfig, KeywordCollectionModule
from modules.analysis.keyword_collection.sources import RansomwareLiveSearch
from modules.ingestion.darkweb import DarkwebModule
from modules.ingestion.darkweb.config import DarkwebConfig
from modules.ingestion.darkweb.errors import FeedError

_KEYWORD = os.environ.get("KEYWORD_COLLECTION_IT_KEYWORD", "lockbit")


def _evidence(tmp_path: Path) -> EvidenceView:
    ref = tmp_path / "ref.txt"
    ref.write_text(_KEYWORD, encoding="utf-8")
    return EvidenceView(
        evidence_id="EV-IT-KC",
        sha256="a" * 64,
        copy_path=ref,
        original_filename="ref.txt",
        evidence_type="keyword",
        size_bytes=ref.stat().st_size,
    )


@pytest.mark.integration
def test_integration_keyword_fanout_merges_one_collection(tmp_path: Path) -> None:
    """A real keyword fanned out live across the 3 connectors merges hits into one collection.

    Ransomware.live needs no key; OTX and MalwareBazaar do. Any source without a key (or that is
    unreachable) surfaces as an explicit error finding — the module still returns a valid, one-
    custody collection built from whatever answered. The test skips only if EVERY source both
    returned zero hits AND errored (nothing reachable); otherwise it asserts real hits merged into
    the single collection.
    """
    module = KeywordCollectionModule(KeywordCollectionConfig())
    result = module.analyze(_evidence(tmp_path), tmp_path)

    # One collection/custody record, and every finding/relationship shares the one evidence_id.
    collections = [f for f in result.findings if "keyword collection for" in f.summary.lower()]
    assert len(collections) == 1
    assert {f.evidence_id for f in result.findings} == {"EV-IT-KC"}
    assert all(r.evidence_id == "EV-IT-KC" for r in result.relationships)

    # VT + Shodan are always recorded as excluded, live too.
    excluded_text = " ".join(
        f.summary
        for f in result.findings
        if "not keyword-searchable on current tier" in f.summary.lower()
    )
    assert "VirusTotal" in excluded_text and "Shodan" in excluded_text

    errored = {e.message.split(" keyword")[0] for e in result.errors}
    if not result.entities and len(errored) == 3:
        pytest.skip(f"all three sources unreachable/unauthorized: {sorted(errored)}")

    # Real hits merged into the single collection under one confidence.
    assert result.entities, "at least one live source returned hits for the keyword"
    assert all(e.confidence is not None for e in result.entities)
    assert all(e.attributes.get("sources") for e in result.entities)
    sources_with_hits = sorted({s for e in result.entities for s in e.attributes["sources"]})
    print(  # noqa: T201 — surfaces which sources returned live hits in `pytest -rP`
        f"\n[live keyword collection] keyword={_KEYWORD!r} entities={len(result.entities)} "
        f"sources_with_hits={sources_with_hits} errors={sorted(errored)}"
    )


@pytest.mark.integration
def test_integration_ransomwarelive_keyless_search(tmp_path: Path) -> None:
    """Ransomware.live is keyless: a live keyword search over the static mirror returns claims.

    Skips only if the static mirror is unreachable (blocked egress). Otherwise asserts the keyless
    connector returns real victim claims for a well-known group keyword — the one source that needs
    no secret to demonstrate a live hit.
    """
    darkweb = DarkwebModule(DarkwebConfig(cache_dir=tmp_path / "cache"))
    adapter = RansomwareLiveSearch(darkweb, max_hits=25)
    try:
        hits = adapter.search(_KEYWORD)
    except (FeedError, DataSourceError, OSError) as exc:
        pytest.skip(f"ransomware.live static mirror unreachable: {exc}")
    # A well-known group keyword should match at least one victim claim on the live mirror.
    assert hits, f"expected live ransomware.live hits for keyword {_KEYWORD!r}"
    assert all(h.source == "Ransomware.live" for h in hits)
    print(f"\n[live ransomware.live] keyword={_KEYWORD!r} hits={len(hits)}")  # noqa: T201
