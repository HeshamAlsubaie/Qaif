"""Unit tests for WazuhSource: the read-only _search request (auth/TLS/index exclusion), parsing.

The transport HTTP is mocked (no live Indexer in CI). What is proven: the source builds the right
``_search`` request (basic-auth creds, the TLS flag, the index expression WITH the stale ``2025.*``
exclusion), is structurally READ-ONLY (only a search operation exists — no write/index/delete), and
parses a mocked hit response into raw alert hits.
"""

from __future__ import annotations

from typing import Any

import pytest

from modules.ingestion.wazuh import (
    HttpWazuhTransport,
    WazuhConfig,
    WazuhNotConfiguredError,
    WazuhSource,
)

_CONFIG = WazuhConfig(
    url="https://172.20.10.3:9200/",  # trailing slash trimmed by the source
    user="admin",
    password="secret",  # pragma: allowlist secret  # noqa: S106
    verify_tls=False,
)


class _FakeTransport:
    """Records the single _search call and returns a canned response. Has ONLY a search method —
    there is structurally no write/index/delete path (read-only by construction)."""

    def __init__(self, response: dict[str, Any]) -> None:
        self._response = response
        self.calls: list[dict[str, Any]] = []

    def search(
        self,
        url: str,
        body: dict[str, Any],
        *,
        auth: tuple[str, str],
        verify_tls: bool,
        timeout: float,
    ) -> dict[str, Any]:
        self.calls.append(
            {"url": url, "body": body, "auth": auth, "verify_tls": verify_tls, "timeout": timeout}
        )
        return self._response


def _one_hit_response() -> dict[str, Any]:
    return {
        "hits": {
            "hits": [
                {
                    "_id": "alert-1",
                    "_index": "wazuh-alerts-4.x-2026.08.29",
                    "_source": {
                        "@timestamp": "2026-08-29T16:15:00.000Z",
                        "rule": {"id": "5710", "level": 5, "description": "ssh"},
                        "agent": {"id": "001", "name": "web-01"},
                        "full_log": "Failed password from 203.0.113.5",
                    },
                }
            ]
        }
    }


def test_search_builds_read_only_request_with_auth_tls_and_stale_exclusion() -> None:
    transport = _FakeTransport(_one_hit_response())
    source = WazuhSource(_CONFIG, transport=transport)

    hits = source.search(size=25, min_level=5, agent="web-01")

    assert len(transport.calls) == 1  # exactly ONE _search call — read-only, no batching of writes
    call = transport.calls[0]

    # The URL is the _search endpoint over the index expression WITH the stale 2025.* exclusion.
    assert call["url"].endswith("/_search")
    assert call["url"].startswith("https://172.20.10.3:9200/")  # trailing slash trimmed
    assert "wazuh-alerts-*" in call["url"]
    assert ",-wazuh-alerts-*2025*" in call["url"]  # negative-index target excludes stale data

    # Basic-auth credentials and the TLS flag are passed through from config.
    assert call["auth"] == ("admin", "secret")  # pragma: allowlist secret
    assert call["verify_tls"] is False

    # Newest-first, size-capped, with the requested filters.
    body = call["body"]
    assert body["size"] == 25
    assert body["sort"] == [{"@timestamp": {"order": "desc"}}]
    filters = body["query"]["bool"]["filter"]
    assert {"range": {"rule.level": {"gte": 5}}} in filters
    assert any("agent.name" in str(f) for f in filters)

    # The mocked hit response parses to raw alert hits.
    assert len(hits) == 1
    assert hits[0]["_id"] == "alert-1"


def test_time_window_filter_is_applied() -> None:
    from datetime import UTC, datetime

    transport = _FakeTransport(_one_hit_response())
    WazuhSource(_CONFIG, transport=transport).search(
        size=10,
        since=datetime(2026, 8, 29, 0, 0, tzinfo=UTC),
        until=datetime(2026, 8, 29, 23, 59, tzinfo=UTC),
    )
    filters = transport.calls[0]["body"]["query"]["bool"]["filter"]
    ranges = [
        f["range"]["@timestamp"] for f in filters if "range" in f and "@timestamp" in f["range"]
    ]
    assert ranges and "gte" in ranges[0] and "lte" in ranges[0]
    assert ranges[0]["gte"].endswith("Z")  # normalized to UTC Z


def test_no_filters_uses_match_all() -> None:
    transport = _FakeTransport(_one_hit_response())
    WazuhSource(_CONFIG, transport=transport).search(size=50)
    assert transport.calls[0]["body"]["query"] == {"match_all": {}}


def test_source_is_structurally_read_only() -> None:
    """No write capability exists: neither the source nor its transport exposes a write/index/delete
    method — reads are the ONLY operation (mirrors the sandbox 'capability is absent' design)."""
    forbidden = ("index", "delete", "update", "bulk", "put", "post", "write", "create")
    for name in forbidden:
        assert not hasattr(WazuhSource, name)
        assert not hasattr(HttpWazuhTransport, name)
    # The transport's ONLY public operation is `search`.
    public = [m for m in dir(HttpWazuhTransport) if not m.startswith("_")]
    assert public == ["search"]


def test_dormant_source_raises_not_configured() -> None:
    """An unconfigured source refuses to search (the module maps this to a dormant feed)."""
    with pytest.raises(WazuhNotConfiguredError):
        WazuhSource(WazuhConfig()).search(size=10)


def test_missing_hits_returns_empty_list() -> None:
    transport = _FakeTransport({"hits": {}})
    assert WazuhSource(_CONFIG, transport=transport).search(size=10) == []
