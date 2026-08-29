"""Real-API integration test for the Triage sandbox connector — READ-ONLY.

Collected by ``pytest -m integration`` (globally via ``testpaths``) and by
``pytest modules/ingestion/sandbox -m integration`` (module-scoped). Deselected by default
(``-m 'not integration'``), so a normal ``make test`` never touches the network.

It makes ONE read: a corpus search for a well-known-public malware family (``family:lockbit``)
against the live Triage API, asserting results come back. There is NO submission and NO
raw-sample download anywhere here — automated tests never submit (that is the whole safety point).
It SKIPS (never fails) when ``TRIAGE_API_KEY`` is absent or the API is unreachable, so a checkout
without the key (or a sandbox with blocked egress) stays green.
"""

from __future__ import annotations

import os

import pytest

from modules.ingestion.sandbox import TriageClient, TriageConfig, TriageError, TriageSource

_LOCKBIT_HASH_ENV = "SANDBOX_IT_HASH"  # optional: a known-public sample hash for the source test


@pytest.mark.integration
def test_integration_search_public_corpus_readonly() -> None:
    """A live corpus search for a well-known public family returns results (READ-ONLY)."""
    key = os.environ.get("TRIAGE_API_KEY")
    if not key:
        pytest.skip("set TRIAGE_API_KEY to run the live read-only Triage corpus search")
    query = os.environ.get("SANDBOX_IT_QUERY", "family:lockbit")
    client = TriageClient(TriageConfig.from_env())
    try:
        results = client.search(query, limit=5)
    except TriageError as exc:
        pytest.skip(f"Triage unreachable/unauthorized: {exc}")
    assert isinstance(results, list)
    assert results, f"the public corpus should return samples for {query!r}"
    # Every result is a sample summary object — a READ of existing public analyses, never a submit.
    assert all(isinstance(item, dict) for item in results)
    print(  # noqa: T201 — surfaces live counts in `pytest -rP`
        f"\n[live triage search] {query!r} returned {len(results)} sample(s); "
        f"ids={[r.get('id') for r in results][:5]}"
    )


@pytest.mark.integration
def test_integration_triage_source_lookup_readonly() -> None:
    """The read-only TriageSource answers a hash lookup against the live corpus — never submits."""
    key = os.environ.get("TRIAGE_API_KEY")
    if not key:
        pytest.skip("set TRIAGE_API_KEY to run the live read-only TriageSource lookup")
    file_hash = os.environ.get(_LOCKBIT_HASH_ENV)
    if not file_hash:
        pytest.skip(f"set {_LOCKBIT_HASH_ENV} to a known-public sample SHA-256 to run this lookup")
    source = TriageSource(TriageClient(TriageConfig.from_env()))
    try:
        report = source.lookup(file_hash)
    except TriageError as exc:
        pytest.skip(f"Triage unreachable/unauthorized: {exc}")
    assert report.source == "Triage"
    assert report.status in {"reported", "not_found"}
    print(  # noqa: T201
        f"\n[live triage source] {file_hash} present={report.present} "
        f"families={[f.name for f in report.families]}"
    )
