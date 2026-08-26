"""Tests for the darkweb ingestion module (modules.ingestion.darkweb).

The data.ransomware.live static mirror is mocked for unit tests: a fake feed
client returns fixture ``victims.json`` / ``groups.json`` payloads keyed by
endpoint, so the field mapping, the lookup selection, the caching/back-off, and
every hard constraint are exercised without a live server. Every constraint (no
interaction, never store victim data, no PII from claim text, no direct onion
access, network isolation, probabilistic output) has a test that proves the
violating path raises or is unreachable. One integration test
(``@pytest.mark.integration``) hits the real keyless mirror read-only; it is
deselected by default and skips when the endpoint is unreachable.

The fixture shapes below are the REAL, live-verified mirror shapes (2026-08-26),
not the old REST docs — ``post_title`` / ``group_name`` / ``discovered`` /
``published`` for victims, ``locations[].fqdn`` for group onions.
"""

from __future__ import annotations

import contextlib
import io
import urllib.error
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from minio import Minio

from core.contracts import (
    Entity,
    EntityType,
    ForensicModule,
    ModuleRegistry,
    ModuleResult,
    RelationshipType,
    validate_result,
)
from core.evidence.view import EvidenceView
from modules.ingestion.darkweb import (
    DarkwebConfig,
    DarkwebFeedClient,
    DarkwebModule,
    DirectAccessNotAuthorizedError,
    NetworkIsolationError,
    build_module,
)
from modules.ingestion.darkweb.cache import RateLimiter, ResponseCache
from modules.ingestion.darkweb.feeds import (
    onions_for_group,
    parse_groups,
    parse_victims,
)

# Claim text containing PII-like strings the module must NEVER turn into entities.
_CLAIM_EMAIL = "ceo@victim-corp.example"
_CLAIM_CARD = "4111 1111 1111 1111"  # pragma: allowlist secret

# A real-shaped victims.json record. `published` uses a NON-UTC offset (+03:00) so
# the R8 companion has something to preserve; `discovered` is UTC. `description` is
# opaque attacker claim text — recorded as finding text, never parsed for PII (R9).
VICTIM_RECORD: dict[str, Any] = {
    "post_title": "Gill Rock Drill",
    "group_name": "akira",
    "discovered": "2026-08-26T13:51:51.381305+00:00",
    "published": "2026-08-25T12:00:00+03:00",
    "website": "gillrockdrill.example",
    "country": "US",
    "activity": "Manufacturing",
    "description": f"We will upload 5GB soon: passports, DLs, financials. Contact {_CLAIM_EMAIL}.",
    "post_url": "https://data.ransomware.live/posts/akira-gill-rock",
    "extrainfos": {},
}
OTHER_VICTIM: dict[str, Any] = {
    "post_title": "Beta LLC",
    "group_name": "otherlock",
    "discovered": "2026-08-20T00:00:00+00:00",
    "published": "2026-08-20T00:00:00+00:00",
    "country": "",  # empty string -> treated as absent
    "activity": "Retail",
    "description": "sample",
    "extrainfos": {"records": 12},
}
# A real-shaped groups.json record: onion mirrors live in locations[].fqdn.
GROUP_RECORD: dict[str, Any] = {
    "name": "akira",
    "date": "2023-03-01",
    "type": {"raas": True},
    "_victim_count": 42,
    "description": "a ransomware operation",
    "locations": [
        {"fqdn": "akiraleaksite234abcd.onion", "available": True},
        {"fqdn": "akiramirror5678efgh.onion", "available": False},
    ],
}
GROUPS_LIST: list[dict[str, Any]] = [GROUP_RECORD, {"name": "otherlock", "locations": []}]

_BASE = "https://data.ransomware.live"


class FakeFeedClient:
    """A read-only feed client stub that returns a payload per endpoint fragment."""

    def __init__(self, by_endpoint: dict[str, Any]) -> None:
        self._by_endpoint = by_endpoint
        self.urls: list[str] = []

    def get_json(self, url: str) -> object:
        self.urls.append(url)
        for fragment, payload in self._by_endpoint.items():
            if fragment in url:
                return payload
        return []


def _search_client() -> FakeFeedClient:
    return FakeFeedClient({"victims.json": [VICTIM_RECORD]})


def _group_client() -> FakeFeedClient:
    return FakeFeedClient(
        {"groups.json": GROUPS_LIST, "victims.json": [VICTIM_RECORD, OTHER_VICTIM]}
    )


def _module(
    client: FakeFeedClient | None = None, **config: Any
) -> tuple[DarkwebModule, FakeFeedClient]:
    feed = client or _search_client()
    return DarkwebModule(DarkwebConfig(**config), feed_client=feed), feed


def _evidence(
    tmp_path: Path, *, evidence_type: str = "darkweb-feed", reference: str = ""
) -> EvidenceView:
    ref = tmp_path / "ref.txt"
    ref.write_text(reference, encoding="utf-8")
    return EvidenceView(
        evidence_id="EV-D",
        sha256="a" * 64,
        copy_path=ref,
        original_filename="ref.txt",
        evidence_type=evidence_type,
        size_bytes=ref.stat().st_size,
    )


def _by_type(result: ModuleResult, entity_type: EntityType) -> list[Entity]:
    return [e for e in result.entities if e.entity_type is entity_type]


# --- field mapping: victims.json -------------------------------------------


def test_victims_maps_real_record_to_entities(tmp_path: Path) -> None:
    module, client = _module()
    result = module.analyze(_evidence(tmp_path, reference="gill"), tmp_path)
    # keyword reference -> the flat victims.json dump (filtered client-side).
    assert client.urls == [f"{_BASE}/victims.json"]
    victim = _by_type(result, EntityType.VICTIM_ORG)[0]
    group = _by_type(result, EntityType.ALIAS)[0]
    assert victim.value == "Gill Rock Drill"  # post_title -> VictimOrg
    assert group.value == "akira"  # group_name -> Alias
    # country / activity(sector) ride as VictimOrg metadata; provenance links too.
    assert victim.attributes["country"] == "US"
    assert victim.attributes["sector"] == "Manufacturing"
    assert victim.attributes["post_url"] == "https://data.ransomware.live/posts/akira-gill-rock"
    assert victim.attributes["website"] == "gillrockdrill.example"


def test_discovered_and_published_are_two_utc_timestamps_with_r8_companions(
    tmp_path: Path,
) -> None:
    module, _ = _module()
    result = module.analyze(_evidence(tmp_path, reference="gill"), tmp_path)
    victim = _by_type(result, EntityType.VICTIM_ORG)[0]
    # discovered: observed event, already UTC -> companion "UTC".
    assert victim.attributes["discovered"] == "2026-08-26T13:51:51.381305+00:00"
    assert victim.attributes["discovered_original_tz"] == "UTC"
    # published: a DISTINCT event, given as +03:00 -> UTC-normalized to 09:00Z, and
    # its ORIGINAL zone preserved separately (R8). discovered != published.
    assert victim.attributes["published"] == "2026-08-25T09:00:00+00:00"
    assert victim.attributes["published_original_tz"] == "+03:00"
    assert victim.attributes["published"] != victim.attributes["discovered"]
    # The finding's timestamp is the observed 'discovered', UTC + R8 companion.
    finding = result.findings[0]
    assert finding.timestamp == datetime(2026, 8, 26, 13, 51, 51, 381305, tzinfo=UTC)
    assert finding.timestamp.tzinfo is UTC
    assert finding.timestamp_original_tz  # R8 companion populated
    # published appears in the finding text as the attacker's claimed publish date.
    assert "Attacker-claimed publish date 2026-08-25" in finding.summary


def test_claimed_edge_runs_group_to_victim(tmp_path: Path) -> None:
    module, _ = _module()
    result = module.analyze(_evidence(tmp_path, reference="gill"), tmp_path)
    rels = result.relationships
    assert rels
    for rel in rels:
        # group --CLAIMED--> victim (self-report), NOT ATTRIBUTED_TO, NOT reversed.
        assert rel.relationship_type is RelationshipType.CLAIMED
        assert rel.relationship_type is not RelationshipType.ATTRIBUTED_TO
        assert rel.source.entity_type is EntityType.ALIAS
        assert rel.target.entity_type is EntityType.VICTIM_ORG
        assert rel.confidence is not None
    assert ("akira", "Gill Rock Drill") in {(r.source.value, r.target.value) for r in rels}


def test_group_mode_filters_victims_and_maps_onions(tmp_path: Path) -> None:
    module, client = _module(_group_client())
    result = module.analyze(_evidence(tmp_path, reference='{"group": "akira"}'), tmp_path)
    # group mode reads groups.json (for onions) AND the victims dump.
    assert f"{_BASE}/groups.json" in client.urls
    assert f"{_BASE}/victims.json" in client.urls
    # locations[].fqdn -> OnionAddress entities.
    onions = {o.value for o in _by_type(result, EntityType.ONION_ADDRESS)}
    assert "akiraleaksite234abcd.onion" in onions
    assert "akiramirror5678efgh.onion" in onions
    # Only akira's claims survive the group filter — Beta LLC (otherlock) is dropped.
    assert [v.value for v in _by_type(result, EntityType.VICTIM_ORG)] == ["Gill Rock Drill"]


def test_groups_mode_enumerates_aliases_and_onions(tmp_path: Path) -> None:
    module, client = _module(FakeFeedClient({"groups.json": GROUPS_LIST}))
    result = module.analyze(_evidence(tmp_path, reference='{"groups": true}'), tmp_path)
    assert client.urls == [f"{_BASE}/groups.json"]
    assert {a.value for a in _by_type(result, EntityType.ALIAS)} == {"akira", "otherlock"}
    onions = {o.value for o in _by_type(result, EntityType.ONION_ADDRESS)}
    assert onions == {"akiraleaksite234abcd.onion", "akiramirror5678efgh.onion"}
    assert result.findings and result.findings[0].output_type == "probabilistic"


def test_empty_reference_defaults_to_groups(tmp_path: Path) -> None:
    module, client = _module(FakeFeedClient({"groups.json": GROUPS_LIST}))
    module.analyze(_evidence(tmp_path, reference=""), tmp_path)
    assert client.urls == [f"{_BASE}/groups.json"]


def test_empty_country_treated_as_absent(tmp_path: Path) -> None:
    module, _ = _module(FakeFeedClient({"victims.json": [OTHER_VICTIM]}))
    result = module.analyze(_evidence(tmp_path, reference="beta"), tmp_path)
    victim = _by_type(result, EntityType.VICTIM_ORG)[0]
    assert "country" not in victim.attributes  # "" is not a country
    assert victim.attributes["sector"] == "Retail"


# --- R9: description is opaque claim text, never mined for PII ---------------


def test_description_is_finding_text_only_and_yields_no_pii_entities(tmp_path: Path) -> None:
    record = {
        **VICTIM_RECORD,
        "description": f"Stolen: email {_CLAIM_EMAIL}, card {_CLAIM_CARD}, passports and DLs.",
    }
    module, _ = _module(FakeFeedClient({"victims.json": [record]}))
    result = module.analyze(_evidence(tmp_path, reference="gill"), tmp_path)
    # No PII entity is EVER produced from parsing the attacker's claim text.
    for banned in (
        EntityType.EMAIL_ADDRESS,
        EntityType.ACCESS_KEY,
        EntityType.LEAKED_CREDENTIAL,
        EntityType.IDENTITY,
    ):
        assert _by_type(result, banned) == []
    # The email/card strings never reach ANY entity value or attribute.
    blob = repr([(e.entity_type, e.value, e.attributes) for e in result.entities])
    assert _CLAIM_EMAIL not in blob
    assert _CLAIM_CARD not in blob
    # ...but the claim text IS recorded as finding text (that a claim was made).
    assert _CLAIM_EMAIL in result.findings[0].summary


def test_extrainfos_counts_only_never_content(tmp_path: Path) -> None:
    record = {
        **VICTIM_RECORD,
        "extrainfos": {"records": 87, "leak": [{"email": _CLAIM_EMAIL}]},
    }
    module, _ = _module(FakeFeedClient({"victims.json": [record]}))
    result = module.analyze(_evidence(tmp_path, reference="gill"), tmp_path)
    victim = _by_type(result, EntityType.VICTIM_ORG)[0]
    # Integer counts survive; the list (potential content) is dropped (R9).
    assert victim.attributes["extrainfos"] == {"records": 87}
    blob = repr([(e.value, e.attributes) for e in result.entities])
    assert _CLAIM_EMAIL not in blob


def test_no_code_path_writes_leaked_content_to_storage_or_db(tmp_path: Path) -> None:
    module, client = _module()
    result = module.analyze(_evidence(tmp_path, reference="gill"), tmp_path)
    # No artifacts: the module writes no derived files and stores no content.
    assert result.artifacts == []
    # The module holds no evidence-store / DB client — nothing that can write bytes.
    held = [getattr(module, name) for name in vars(module)]
    assert not any(isinstance(obj, Minio) for obj in held)
    # Only the metadata dump was queried — never a screenshot/content URL.
    assert client.urls == [f"{_BASE}/victims.json"]
    assert all("screenshot" not in url for url in client.urls)


# --- probabilistic output (R4) ---------------------------------------------


def test_output_is_probabilistic_with_confidence_on_everything(tmp_path: Path) -> None:
    module, _ = _module()
    result = module.analyze(_evidence(tmp_path, reference="gill"), tmp_path)
    assert result.entities and result.relationships
    assert all(e.confidence is not None for e in result.entities)
    assert all(r.confidence is not None for r in result.relationships)
    validate_result("probabilistic", result)


def test_probabilistic_entity_without_confidence_rejected_by_contract() -> None:
    now = datetime(2024, 1, 1, tzinfo=UTC)
    entity = Entity.model_validate(
        {
            "entity_type": EntityType.VICTIM_ORG,
            "value": "Acme Corp",
            "first_seen": now,
            "last_seen": now,
            "source_module": "ingestion.darkweb",
        }
    )
    assert entity.confidence is None
    with pytest.raises(ValueError, match="confidence"):
        validate_result(
            "probabilistic", ModuleResult(output_type="probabilistic", entities=[entity])
        )


def test_every_finding_is_probabilistic_with_reasoning(tmp_path: Path) -> None:
    module, _ = _module()
    result = module.analyze(_evidence(tmp_path, reference="gill"), tmp_path)
    assert result.findings
    for finding in result.findings:
        assert finding.output_type == "probabilistic"
        assert finding.confidence is not None
        assert finding.method_description.strip()
        assert "data.ransomware.live" in finding.method_description
        assert finding.limitations.strip()
        assert "not confirmed evidence" in finding.summary


# --- constraint 1: no interaction (read-only client surface) ---------------


def test_feed_client_is_read_only_with_no_write_capability() -> None:
    client = DarkwebFeedClient(frozenset({"data.ransomware.live"}), 5.0)
    public = {m for m in dir(client) if not m.startswith("_") and callable(getattr(client, m))}
    assert public == {"get_json"}  # the entire surface is one read method
    for forbidden in ("post", "put", "submit", "upload", "write", "send", "create", "delete"):
        assert not hasattr(client, forbidden)


# --- constraint 3: no direct onion access (MANDATED to stay green) ----------


def test_direct_onion_access_raises() -> None:
    with pytest.raises(DirectAccessNotAuthorizedError, match="feeds-only"):
        DarkwebModule(DarkwebConfig(direct_onion_access=True))


def test_direct_onion_access_raises_even_with_legal_authorization_set() -> None:
    with pytest.raises(DirectAccessNotAuthorizedError):
        DarkwebModule(DarkwebConfig(direct_onion_access=True, legal_authorization="Judge X"))


# --- constraint 4: network isolation (MANDATED to stay green) ---------------


def test_feed_client_is_not_the_evidence_store_client() -> None:
    client = DarkwebFeedClient(DarkwebConfig().allowed_hosts, 5.0)
    assert not isinstance(client, Minio)


def test_feed_client_cannot_be_pointed_at_the_evidence_store() -> None:
    client = DarkwebFeedClient(DarkwebConfig().allowed_hosts, 5.0)
    with pytest.raises(NetworkIsolationError):
        client.get_json("http://127.0.0.1:9000/qaif-evidence/leak.bin")
    with pytest.raises(NetworkIsolationError):
        client.get_json("https://minio.internal/bucket/object")


def test_cloudflare_gated_api_host_is_not_reachable_from_the_egress() -> None:
    # The Cloudflare-gated REST host is intentionally OUT of the default allowlist,
    # so even a v2-shaped URL cannot be fetched — the egress refuses the host.
    client = DarkwebFeedClient(DarkwebConfig().allowed_hosts, 5.0)
    with pytest.raises(NetworkIsolationError):
        client.get_json("https://api.ransomware.live/v2/groups")


def test_default_allowlist_is_the_static_mirror_only() -> None:
    hosts = DarkwebConfig().allowed_hosts
    assert hosts == frozenset({"data.ransomware.live"})
    assert "127.0.0.1" not in hosts
    assert not any("minio" in host for host in hosts)
    assert "api.ransomware.live" not in hosts  # Cloudflare-gated, kept out


# --- transport: header, caching, 429 back-off -------------------------------


def test_get_json_reads_allowlisted_host_via_mocked_opener(monkeypatch: pytest.MonkeyPatch) -> None:
    client = DarkwebFeedClient(frozenset({"data.ransomware.live"}), 5.0, api_key="k")

    @contextlib.contextmanager
    def fake_open(request: Any, timeout: float) -> Any:  # noqa: ANN401
        assert request.get_header("X-api-key") == "k"
        yield io.BytesIO(b'{"data": []}')

    monkeypatch.setattr(client._opener, "open", fake_open)
    assert client.get_json("https://data.ransomware.live/groups.json") == {"data": []}


def test_get_json_wraps_network_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    from modules.ingestion.darkweb.errors import FeedError

    client = DarkwebFeedClient(frozenset({"data.ransomware.live"}), 5.0)

    def boom(request: Any, timeout: float) -> Any:  # noqa: ANN401
        raise OSError("connection refused")

    monkeypatch.setattr(client._opener, "open", boom)
    with pytest.raises(FeedError, match="connection refused"):
        client.get_json("https://data.ransomware.live/groups.json")


def test_429_triggers_backoff_and_rerun_hits_cache_zero_calls(tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path / "cache", ttl_seconds=3600)
    limiter = RateLimiter(0.0, sleep=lambda _s: None)
    client = DarkwebFeedClient(
        frozenset({"data.ransomware.live"}), 5.0, cache=cache, limiter=limiter
    )
    state = {"n": 0}

    @contextlib.contextmanager
    def flaky(request: Any, timeout: float) -> Any:  # noqa: ANN401
        state["n"] += 1
        if state["n"] == 1:
            raise urllib.error.HTTPError(request.full_url, 429, "Too Many", {}, None)  # type: ignore[arg-type]
        yield io.BytesIO(b'{"ok": true}')

    client._opener.open = flaky  # type: ignore[method-assign]
    url = "https://data.ransomware.live/groups.json"
    assert client.get_json(url) == {"ok": True}
    assert state["n"] == 2  # one 429, backed off, retried once
    # Re-run: served from cache, ZERO new network calls.
    assert client.get_json(url) == {"ok": True}
    assert state["n"] == 2


# --- constraint 7 + conformance --------------------------------------------


def test_supports_gates_on_darkweb_feed_type(tmp_path: Path) -> None:
    module, _ = _module()
    assert module.supports(_evidence(tmp_path, evidence_type="darkweb-feed")) is True
    assert module.supports(_evidence(tmp_path, evidence_type="ransomware-feed")) is True
    assert module.supports(_evidence(tmp_path, evidence_type="pcap")) is False
    assert module.supports(_evidence(tmp_path, evidence_type="ioc")) is False


def test_module_conformance_and_registration() -> None:
    module, _ = _module()
    assert isinstance(module, ForensicModule)
    assert module.module_id == "ingestion.darkweb"
    assert module.output_type == "probabilistic"
    registry = ModuleRegistry()
    registry.register(module)
    assert "ingestion.darkweb" in registry


def test_build_module_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("DARKWEB_FEED_URL", "DARKWEB_DIRECT_ONION", "DARKWEB_API_KEY", "DARKWEB_CACHE_DIR"):
        monkeypatch.delenv(key, raising=False)
    module = build_module()
    assert module.module_id == "ingestion.darkweb"
    assert module.output_type == "probabilistic"


# --- feed parser units ------------------------------------------------------


def test_parse_victims_maps_fields_and_skips_incomplete() -> None:
    payload = [
        VICTIM_RECORD,
        {"post_title": "no group"},  # skipped
        {"group_name": "only group"},  # skipped
        "not-a-dict",  # skipped
    ]
    claims = parse_victims(payload, f"{_BASE}/victims.json")
    assert len(claims) == 1
    claim = claims[0]
    assert claim.group == "akira" and claim.victim == "Gill Rock Drill"
    assert claim.discovered is not None and claim.discovered.tzinfo is not None
    assert claim.published is not None and claim.published.utcoffset() is not None
    assert claim.country == "US" and claim.activity == "Manufacturing"


def test_parse_victims_bad_dates_and_wrapped_payload() -> None:
    claims = parse_victims(
        {"victims": [{"group_name": "G", "post_title": "V", "discovered": "not-a-date"}]},
        f"{_BASE}/victims.json",
    )
    assert claims[0].discovered is None
    assert claims[0].published is None
    assert parse_victims("garbage", f"{_BASE}/x") == []


def test_extrainfos_counts_take_only_integers() -> None:
    from modules.ingestion.darkweb.feeds import _counts_only

    counts = dict(
        _counts_only(
            {
                "employees": 10,
                "users": 5,
                "flag": True,  # bool excluded
                "note": "text",  # string dropped
                "records": [{"email": "x@y"}],  # content dropped
                "ratio": 2.0,  # integer-valued float kept
            }
        )
    )
    assert counts == {"employees": 10, "users": 5, "ratio": 2}


def test_minimal_record_exercises_empty_finding_branches(tmp_path: Path) -> None:
    module, _ = _module(FakeFeedClient({"victims.json": [{"group_name": "G", "post_title": "V"}]}))
    result = module.analyze(_evidence(tmp_path, reference="v"), tmp_path)
    # No extrainfos -> no extrainfos attribute; no PII entities either.
    victim = _by_type(result, EntityType.VICTIM_ORG)[0]
    assert "extrainfos" not in victim.attributes
    finding = result.findings[0]
    assert "an unstated date" in finding.summary  # no discovered
    assert "Victim country" not in finding.summary  # no country
    assert "Sector:" not in finding.summary  # no activity


def test_parse_groups_and_onion_extraction() -> None:
    profiles = parse_groups(GROUPS_LIST)
    assert [p.name for p in profiles] == ["akira", "otherlock"]
    assert profiles[0].onions == (
        "akiraleaksite234abcd.onion",
        "akiramirror5678efgh.onion",
    )
    assert profiles[0].raas is True and profiles[0].victim_count == 42
    assert profiles[1].onions == ()
    # bare-string locations and a missing group are handled.
    assert onions_for_group([{"name": "z", "locations": ["plain.onion"]}], "z") == ("plain.onion",)
    assert onions_for_group(GROUPS_LIST, "akira") == profiles[0].onions
    assert onions_for_group(GROUPS_LIST, "missing") == ()
    assert parse_groups("not-a-list") == []


# --- integration (real keyless static mirror, read-only) --------------------


@pytest.mark.integration
def test_integration_real_ransomware_live_mirror(tmp_path: Path) -> None:
    """Hit the REAL data.ransomware.live mirror read-only and assert a real record
    parses to the expected group/onion shape. Makes a genuine network call."""
    from modules.ingestion.darkweb.errors import FeedError

    config = DarkwebConfig()
    client = DarkwebFeedClient(config.allowed_hosts, config.timeout_seconds)
    url = f"{config.feed_base_url.rstrip('/')}/groups.json"
    try:
        payload = client.get_json(url)  # real HTTP GET, read-only
    except (urllib.error.URLError, OSError, FeedError) as exc:
        pytest.skip(f"data.ransomware.live unreachable: {exc}")
    profiles = parse_groups(payload)
    assert profiles, "the live mirror returned zero group records"
    # At least one real group parses to the expected shape (name + onion mirror).
    assert all(p.name for p in profiles)
    assert any(p.onions for p in profiles), "no group in the live mirror had an onion mirror"

    # And the full module path yields probabilistic output with no artifacts, live.
    module = DarkwebModule(config)
    result = module.analyze(_evidence(tmp_path, reference='{"groups": true}'), tmp_path)
    assert result.artifacts == []  # never stores content, even live
    assert all(f.output_type == "probabilistic" for f in result.findings)
    assert _by_type(result, EntityType.ALIAS)
