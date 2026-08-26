"""Tests for the darkweb ingestion module (modules.ingestion.darkweb).

The feed is mocked for unit tests. Every hard constraint (no interaction, never
store victim data, no direct onion access, network isolation, probabilistic
output) has a test that proves the violating path raises or is unreachable. One
integration test (``@pytest.mark.integration``) hits the real ransomware.live feed
read-only; it is deselected by default.
"""

from __future__ import annotations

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
from modules.ingestion.darkweb.feeds import parse_recent_victims

# EIP-55 spec example EVM address (public constant, also used by the IOC tests).
_WALLET = "0x52908400098527886E0F7030069857D2E4169EE7"  # pragma: allowlist secret

# A ransomware.live-style recent-victims payload. Includes a `screenshot` content
# URL that the module must NEVER fetch.
FEED_PAYLOAD: list[dict[str, Any]] = [
    {
        "group_name": "TestLock",
        "victim": "Acme Corp",
        "discovered": "2024-03-01",
        "description": "internal financial documents",
        "screenshot": "https://api.ransomware.live/screenshots/acme.png",  # must NOT be fetched
        "onions": ["http://testlockleaksite234.onion"],
        "wallets": [_WALLET],
        "credentials_count": 1240,
    },
    {
        "group_name": "TestLock",
        "victim": "Beta LLC",
        "published": "2024-03-02",
        "description": "HR records",
    },
]
_FEED_URL = "https://api.ransomware.live/v2/recentvictims"


class FakeFeedClient:
    """A read-only feed client stub that records every URL it is asked to fetch."""

    def __init__(self, payload: Any) -> None:  # noqa: ANN401
        self._payload = payload
        self.urls: list[str] = []

    def get_json(self, url: str) -> object:
        self.urls.append(url)
        return self._payload


def _module(payload: Any = FEED_PAYLOAD, **config: Any) -> tuple[DarkwebModule, FakeFeedClient]:  # noqa: ANN401
    client = FakeFeedClient(payload)
    return DarkwebModule(DarkwebConfig(**config), feed_client=client), client


def _evidence(
    tmp_path: Path, *, evidence_type: str = "darkweb-feed", query: str = ""
) -> EvidenceView:
    ref = tmp_path / "ref.txt"
    ref.write_text(query, encoding="utf-8")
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


# --- entity mapping ---------------------------------------------------------


def test_ingest_maps_leak_metadata_to_entities(tmp_path: Path) -> None:
    module, _ = _module()
    result = module.analyze(_evidence(tmp_path), tmp_path)
    assert {e.value for e in _by_type(result, EntityType.VICTIM_ORG)} == {"Acme Corp", "Beta LLC"}
    assert {e.value for e in _by_type(result, EntityType.ALIAS)} == {"TestLock"}  # deduped
    assert len(_by_type(result, EntityType.ONION_ADDRESS)) == 1
    assert len(_by_type(result, EntityType.WALLET)) == 1
    # The edge is the group's self-reported claim, group -> CLAIMED -> victim, with a
    # confidence. NOT ATTRIBUTED_TO (reserved for scored attribution, Prompt 4.3), and
    # NOT the reverse direction.
    rels = result.relationships
    assert rels
    for rel in rels:
        assert rel.relationship_type is RelationshipType.CLAIMED
        assert rel.relationship_type is not RelationshipType.ATTRIBUTED_TO
        assert rel.source.entity_type is EntityType.ALIAS  # group is the source
        assert rel.target.entity_type is EntityType.VICTIM_ORG  # victim is the target
        assert rel.confidence is not None
    # Concretely: TestLock CLAIMED Acme Corp / Beta LLC.
    claimed = {(r.source.value, r.target.value) for r in rels}
    assert ("TestLock", "Acme Corp") in claimed
    assert ("TestLock", "Beta LLC") in claimed


def test_wallet_normalizes_via_shared_contract_for_correlation(tmp_path: Path) -> None:
    module, _ = _module()
    result = module.analyze(_evidence(tmp_path), tmp_path)
    wallet = _by_type(result, EntityType.WALLET)[0]
    # Same EIP-55 checksum the crypto-tracing module (Prompt 3.1) would produce, so
    # the two observations correlate to one node — no local normalizer here.
    assert wallet.normalized_value == normalize_ref_wallet(_WALLET)


def normalize_ref_wallet(value: str) -> str:
    from core.contracts import EntityType as _E
    from core.contracts import normalize_value

    return normalize_value(_E.WALLET, value)


def test_leaked_credential_is_a_count_reference_never_content(tmp_path: Path) -> None:
    module, _ = _module()
    result = module.analyze(_evidence(tmp_path), tmp_path)
    creds = _by_type(result, EntityType.LEAKED_CREDENTIAL)
    assert len(creds) == 1
    assert creds[0].value == "1240 credentials claimed"  # a count reference
    assert creds[0].attributes["credential_count"] == 1240
    # The value is a reference, not credential content: no email/password material.
    assert "@" not in creds[0].value and ":" not in creds[0].value


def test_case_scoping_query_filters_claims(tmp_path: Path) -> None:
    module, _ = _module()
    result = module.analyze(_evidence(tmp_path, query="Acme"), tmp_path)
    assert {e.value for e in _by_type(result, EntityType.VICTIM_ORG)} == {"Acme Corp"}


# --- probabilistic output (R4) ---------------------------------------------


def test_output_is_probabilistic_with_confidence_on_everything(tmp_path: Path) -> None:
    module, _ = _module()
    result = module.analyze(_evidence(tmp_path), tmp_path)
    assert all(e.confidence is not None for e in result.entities)
    assert all(r.confidence is not None for r in result.relationships)
    validate_result("probabilistic", result)  # passes: everything carries a confidence


def test_probabilistic_entity_without_confidence_rejected_by_contract() -> None:
    # The first probabilistic module: prove the Phase-1 separation holds — a
    # probabilistic result with a confidence-less entity is rejected.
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
    result = module.analyze(_evidence(tmp_path), tmp_path)
    assert result.findings
    for finding in result.findings:
        # Destined for probabilistic_findings, unstorable in the confirmed `findings`
        # table (which has no method/limitations/confidence columns — Phase 1).
        assert finding.output_type == "probabilistic"
        assert finding.confidence is not None
        assert finding.method_description.strip()
        assert finding.limitations.strip()
        assert "not confirmed evidence" in finding.summary


# --- constraint 1: no interaction ------------------------------------------


def test_feed_client_is_read_only_with_no_write_capability() -> None:
    client = DarkwebFeedClient(frozenset({"api.ransomware.live"}), 5.0)
    public = {m for m in dir(client) if not m.startswith("_") and callable(getattr(client, m))}
    assert public == {"get_json"}  # the entire surface is one read method
    for forbidden in ("post", "put", "submit", "upload", "write", "send", "create", "delete"):
        assert not hasattr(client, forbidden)


# --- constraint 2: never download or store victim data ---------------------


def test_no_code_path_writes_leaked_content_to_storage_or_db(tmp_path: Path) -> None:
    module, client = _module()
    result = module.analyze(_evidence(tmp_path), tmp_path)
    # No artifacts: the module writes no derived files and stores no content.
    assert result.artifacts == []
    # The module holds no evidence-store / DB client — nothing that can write bytes.
    held = [getattr(module, name) for name in vars(module)]
    assert not any(isinstance(obj, Minio) for obj in held)
    # The feed was queried ONLY at the metadata endpoint — never a screenshot/content
    # URL, even though the record carried one.
    assert client.urls == [_FEED_URL]
    assert all(url.endswith("/recentvictims") for url in client.urls)


# --- constraint 3: no direct onion access ----------------------------------


def test_direct_onion_access_raises() -> None:
    with pytest.raises(DirectAccessNotAuthorizedError, match="feeds-only"):
        DarkwebModule(DarkwebConfig(direct_onion_access=True))


def test_direct_onion_access_raises_even_with_legal_authorization_set() -> None:
    # This build does not implement direct access; naming an authorizer does not
    # unlock it here.
    with pytest.raises(DirectAccessNotAuthorizedError):
        DarkwebModule(DarkwebConfig(direct_onion_access=True, legal_authorization="Judge X"))


# --- constraint 4: network isolation ---------------------------------------


def test_feed_client_is_not_the_evidence_store_client() -> None:
    client = DarkwebFeedClient(DarkwebConfig().allowed_hosts, 5.0)
    assert not isinstance(client, Minio)


def test_feed_client_cannot_be_pointed_at_the_evidence_store(tmp_path: Path) -> None:
    client = DarkwebFeedClient(DarkwebConfig().allowed_hosts, 5.0)
    # The MinIO/evidence endpoint host is not on the feed allowlist -> refused.
    with pytest.raises(NetworkIsolationError):
        client.get_json("http://127.0.0.1:9000/qaif-evidence/leak.bin")
    with pytest.raises(NetworkIsolationError):
        client.get_json("https://minio.internal/bucket/object")


def test_default_allowlist_excludes_the_evidence_store() -> None:
    assert "127.0.0.1" not in DarkwebConfig().allowed_hosts
    assert not any("minio" in host for host in DarkwebConfig().allowed_hosts)


def test_get_json_reads_allowlisted_host_via_mocked_opener(monkeypatch: pytest.MonkeyPatch) -> None:
    import contextlib
    import io

    client = DarkwebFeedClient(frozenset({"api.ransomware.live"}), 5.0, api_key="k")

    @contextlib.contextmanager
    def fake_open(request: Any, timeout: float) -> Any:  # noqa: ANN401
        assert request.get_header("X-api-key") == "k"  # api-key header applied
        yield io.BytesIO(b'{"data": []}')

    monkeypatch.setattr(client._opener, "open", fake_open)
    assert client.get_json("https://api.ransomware.live/v2/recentvictims") == {"data": []}


def test_get_json_wraps_network_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    from modules.ingestion.darkweb.errors import FeedError

    client = DarkwebFeedClient(frozenset({"api.ransomware.live"}), 5.0)

    def boom(request: Any, timeout: float) -> Any:  # noqa: ANN401
        raise OSError("connection refused")

    monkeypatch.setattr(client._opener, "open", boom)
    with pytest.raises(FeedError, match="connection refused"):
        client.get_json("https://api.ransomware.live/v2/x")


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


# --- feed parser units ------------------------------------------------------


def test_parse_recent_victims_defensive() -> None:
    payload = {
        "data": [
            {"group_name": "G", "victim": "V", "discovered": "2024-01-02"},
            {"victim": "no group"},  # skipped
            {"group_name": "only group"},  # skipped
            "not-a-dict",  # skipped
        ]
    }
    claims = parse_recent_victims(payload, _FEED_URL)
    assert len(claims) == 1
    assert claims[0].group == "G" and claims[0].victim == "V"
    assert claims[0].disclosed is not None and claims[0].disclosed.tzinfo is not None
    assert claims[0].source_url == _FEED_URL


def test_parse_recent_victims_bad_date_and_shapes() -> None:
    claims = parse_recent_victims(
        [
            {"group": "G", "post_title": "V", "discovered": "not-a-date"},  # unparseable -> None
            {"group": "G2", "victim": "V2", "discovered": 20240101},  # non-str date -> None
        ],
        _FEED_URL,
    )
    assert claims[0].disclosed is None
    assert claims[1].disclosed is None
    assert parse_recent_victims("garbage", _FEED_URL) == []


def test_finding_handles_claim_with_no_date(tmp_path: Path) -> None:
    module, _ = _module(payload=[{"group_name": "G", "victim": "V"}])  # no date field
    result = module.analyze(_evidence(tmp_path), tmp_path)
    assert "an unstated date" in result.findings[0].summary


def test_missing_reference_file_means_no_query_filter(tmp_path: Path) -> None:
    module, _ = _module()
    evidence = EvidenceView(
        evidence_id="EV-D",
        sha256="a" * 64,
        copy_path=tmp_path / "does-not-exist.txt",  # no reference file -> no filter
        original_filename="ref.txt",
        evidence_type="darkweb-feed",
        size_bytes=0,
    )
    result = module.analyze(evidence, tmp_path)
    assert len(_by_type(result, EntityType.VICTIM_ORG)) == 2  # both claims, unfiltered


def test_build_module_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("DARKWEB_FEED_URL", "DARKWEB_DIRECT_ONION", "DARKWEB_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    module = build_module()
    assert module.module_id == "ingestion.darkweb"
    assert module.output_type == "probabilistic"


# --- integration (real feed, read-only) ------------------------------------


@pytest.mark.integration
def test_integration_real_ransomware_live_feed(tmp_path: Path) -> None:
    import urllib.error

    module = DarkwebModule(DarkwebConfig())  # real DarkwebFeedClient
    try:
        result = module.analyze(_evidence(tmp_path), tmp_path)
    except (urllib.error.URLError, OSError) as exc:
        pytest.skip(f"ransomware.live feed unreachable: {exc}")
    # A live read validates the field mapping: real victims -> entities + findings.
    assert _by_type(result, EntityType.VICTIM_ORG), "no VictimOrg parsed — feed shape drifted"
    assert result.findings
    assert all(f.output_type == "probabilistic" for f in result.findings)
    assert result.artifacts == []  # still never stores content, even live
