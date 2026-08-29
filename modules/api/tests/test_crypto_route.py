"""GET /cases/{id}/crypto — the read-only crypto funds-flow trace endpoint.

Proven WITHOUT a database via the shared fake SELECT-only session: the read isolates the trace by
producing module + the per-hop ``distance_hops`` marker, so canned crypto rows (mixed with
non-crypto entities/edges/findings) exercise the same shaping the real dense trace gets. Asserts the
shaped response (origin + wallets + transactions + summary + findings), that everything is
probabilistic with a confidence (R4) and decays with hop, that a case with no trace returns a clean
empty structure, and that adding this GET keeps the API's single write-route invariant intact.
"""

from __future__ import annotations

from datetime import UTC, datetime

from core.cases.models import Case
from core.db.models import Entity, Evidence, ProbabilisticFinding, Relationship
from modules.api.inventory import route_inventory, state_changing_routes
from modules.api.tests.support import CASE_ID, build_rows, make_client

_CASE = 700001
_T_BLOCK1 = datetime(2022, 5, 5, 7, 37, 10, tzinfo=UTC)
_T_BLOCK2 = datetime(2022, 6, 1, 12, 0, 0, tzinfo=UTC)
_T0 = datetime(2026, 5, 1, 9, 0, 0, tzinfo=UTC)

_OFAC = "0x35fB6f6DB4fb05e6A4cE86f2C93691425626d4b1"  # pragma: allowlist secret
_W1 = "0x1111111111111111111111111111111111111111"  # pragma: allowlist secret
_W2 = "0x2222222222222222222222222222222222222222"  # pragma: allowlist secret
_TX1 = "0x" + "ab" * 32  # pragma: allowlist secret
_TX2 = "0x" + "cd" * 32  # pragma: allowlist secret


def _wallet(eid: int, value: str, hop: int, confidence: float) -> Entity:
    return Entity(
        id=eid,
        case_id=_CASE,
        entity_type="Wallet",
        value=value,
        normalized_value=value,
        first_seen=_T_BLOCK1,
        first_seen_original_tz="UTC",
        last_seen=_T_BLOCK1,
        last_seen_original_tz="UTC",
        source_module="analysis.crypto",
        attributes={"chain": "ethereum", "distance_hops": hop},
        confidence=confidence,
    )


def _transaction(
    eid: int,
    txid: str,
    hop: int,
    amount: str,
    src: str,
    dst: str,
    when: datetime,
    confidence: float,
) -> Entity:
    return Entity(
        id=eid,
        case_id=_CASE,
        entity_type="Transaction",
        value=txid,
        normalized_value=txid,
        first_seen=when,
        first_seen_original_tz="UTC",
        last_seen=when,
        last_seen_original_tz="UTC",
        source_module="analysis.crypto",
        attributes={
            "chain": "ethereum",
            "amount": amount,
            "distance_hops": hop,
            "input_addresses": [src],
            "output_addresses": [dst],
        },
        confidence=confidence,
    )


def _funded(rid: int, source_id: int, target_id: int, confidence: float) -> Relationship:
    return Relationship(
        id=rid,
        case_id=_CASE,
        source_entity_id=source_id,
        target_entity_id=target_id,
        rel_type="FUNDED",
        observed_at=_T_BLOCK1,
        observed_at_original_tz="UTC",
        source_module="analysis.crypto",
        evidence_id=900,  # cites the crypto-reference
        confidence=confidence,
    )


def _prob_finding(
    fid: int, module_id: str, title: str, description: str, confidence: float
) -> ProbabilisticFinding:
    return ProbabilisticFinding(
        id=fid,
        case_id=_CASE,
        evidence_id=900,
        module_id=module_id,
        severity="medium",
        title=title,
        description=description,
        observed_at=_T0,
        observed_at_original_tz="UTC",
        confidence=confidence,
        method_description="in-house breadth-first traversal of the ethereum transaction graph",
        limitations="an address is not a person; confidence decays with hop distance",
    )


def _crypto_case() -> tuple[Case, dict[type, list[object]]]:
    """A small stored crypto trace, mixed with non-crypto rows that MUST be excluded."""
    case = Case(
        id=_CASE,
        case_number="QAIF-DEMO-2026-001",
        title="demo",
        status="open",
        classification="restricted",
        opened_at=_T0,
        opened_by="scripts.seed_case",
        closed_at=None,
    )
    reference = Evidence(
        id=900,
        case_id=_CASE,
        original_filename="ofac-lazarus-wallet.crypto-ref.json",
        evidence_type="crypto-reference",
        sha256="1" * 64,
        size_bytes=128,
        storage_uri="s3://qaif-demo/ofac-lazarus-wallet.crypto-ref.json",
        storage_version_id="ver-1",
        acquired_at=_T0,
        acquired_at_original_tz="UTC",
        acquired_by="scripts.seed_case",
        source_description="OFAC SDN-listed address (Lazarus/DPRK-associated), sanctions data",
    )
    # A crypto Wallet with NO distance_hops (e.g. a standalone seeded wallet) — must be excluded.
    non_trace_wallet = Entity(
        id=4,
        case_id=_CASE,
        entity_type="Wallet",
        value="0x8576aCC5C05D6Ce88f4e49bf65BDF0C62F91353C",  # pragma: allowlist secret
        normalized_value="0x8576aCC5C05D6Ce88f4e49bf65BDF0C62F91353C",  # pragma: allowlist secret
        first_seen=_T0,
        first_seen_original_tz="UTC",
        last_seen=_T0,
        last_seen_original_tz="UTC",
        source_module="analysis.crypto",
        attributes={},  # no distance_hops ⇒ not part of a trace
        confidence=0.6,
    )
    # A non-crypto entity — must be excluded from the trace.
    domain = Entity(
        id=5,
        case_id=_CASE,
        entity_type="Domain",
        value="evil.example",
        normalized_value="evil.example",
        first_seen=_T0,
        first_seen_original_tz="UTC",
        last_seen=_T0,
        last_seen_original_tz="UTC",
        source_module="analysis.ioc",
        attributes={},
        confidence=None,
    )
    rows: dict[type, list[object]] = {
        Evidence: [reference],
        Entity: [
            _wallet(1, _OFAC, hop=0, confidence=0.6),
            _wallet(2, _W1, hop=1, confidence=0.51),
            _wallet(3, _W2, hop=2, confidence=0.4335),
            _transaction(10, _TX1, 1, "1.5", _OFAC, _W1, _T_BLOCK1, 0.51),
            _transaction(11, _TX2, 2, "0.75", _W1, _W2, _T_BLOCK2, 0.4335),
            non_trace_wallet,
            domain,
        ],
        Relationship: [
            _funded(20, 1, 2, 0.51),
            _funded(21, 2, 3, 0.4335),
        ],
        ProbabilisticFinding: [
            _prob_finding(
                30,
                "analysis.crypto",
                "[crypto funds-flow] Traced ethereum funds both from the seed to depth 2",
                "A probabilistic funds-flow reconstruction — an indicator, not confirmed evidence.",
                0.6,
            ),
            _prob_finding(
                31,
                "analysis.crypto",
                "[crypto funds-flow] Breadth truncation at 0x1aff… (hop 1, forward)",
                "Some branches were NOT followed — this trace is not exhaustive at that node.",
                0.51,
            ),
            # A non-crypto probabilistic finding — must be excluded.
            _prob_finding(
                40, "analysis.classifier", "Likely Conti-family sample", "family strings", 0.82
            ),
        ],
    }
    return case, rows


def test_crypto_trace_returns_shaped_story() -> None:
    """Origin + wallets + transactions + summary + findings, isolated from non-crypto rows."""
    case, rows = _crypto_case()
    client, reader, _ = make_client(case=case, rows=rows)

    resp = client.get(f"/cases/{_CASE}/crypto")
    assert resp.status_code == 200
    body = resp.json()

    assert body["present"] is True
    assert body["tier"] == "probabilistic"

    # Origin = the hop-0 OFAC wallet, with its sanction provenance from the cited reference.
    origin = body["origin"]
    assert origin["value"] == _OFAC
    assert origin["tier"] == "probabilistic"
    assert origin["confidence"] == 0.6
    assert "OFAC" in origin["sanction_provenance"]
    assert origin["reference_evidence_id"] == 900

    # Wallets: the 3 TRACED addresses only (no-hop wallet + domain excluded), hop-ordered.
    wallets = body["wallets"]
    assert [w["value"] for w in wallets] == [_OFAC, _W1, _W2]
    assert [w["hop"] for w in wallets] == [0, 1, 2]
    # Confidence decays with hop (strictly decreasing).
    confidences = [w["confidence"] for w in wallets]
    assert confidences == sorted(confidences, reverse=True)
    assert confidences[0] > confidences[-1]

    # Transactions: the FUNDED flow — source→target, amount, txid, UTC + tz, hop.
    txs = body["transactions"]
    assert [t["txid"] for t in txs] == [_TX1, _TX2]
    first = txs[0]
    assert first["amount"] == "1.5"
    assert first["source_addresses"] == [_OFAC]
    assert first["target_addresses"] == [_W1]
    assert first["hop"] == 1
    assert first["original_tz"] == "UTC"
    assert first["timestamp"].startswith("2022-05-05T07:37:10")

    # Summary aggregates so the view can headline instead of dumping a hairball.
    assert body["summary"] == {
        "total_wallets": 3,
        "total_transactions": 2,
        "total_funded_edges": 2,
        "max_hop": 2,
        "truncation_findings": 1,
        "finding_count": 2,
    }

    # Findings: the crypto trace summary + truncation note (the non-crypto finding is excluded),
    # summary first then the truncation disclosure.
    findings = body["findings"]
    assert len(findings) == 2
    assert findings[0]["truncation"] is False
    assert findings[1]["truncation"] is True

    # Read-only: the endpoint never attempted a write.
    assert reader.writes_attempted == 0


def test_crypto_trace_everything_probabilistic_with_confidence() -> None:
    """R4: every wallet, transaction, and finding is probabilistic and carries a confidence."""
    case, rows = _crypto_case()
    client, _, _ = make_client(case=case, rows=rows)

    body = client.get(f"/cases/{_CASE}/crypto").json()

    for wallet in body["wallets"]:
        assert wallet["tier"] == "probabilistic"
        assert wallet["confidence"] is not None
    for tx in body["transactions"]:
        assert tx["tier"] == "probabilistic"
        assert tx["confidence"] is not None
    for finding in body["findings"]:
        assert finding["tier"] == "probabilistic"
        assert finding["confidence"] is not None


def test_crypto_trace_empty_case_is_clean_empty() -> None:
    """A case with no stored crypto trace returns a clean empty structure — not a 500."""
    case, rows = build_rows()  # the standard non-crypto case
    client, reader, _ = make_client(case=case, rows=rows)

    resp = client.get(f"/cases/{CASE_ID}/crypto")
    assert resp.status_code == 200
    body = resp.json()

    assert body["present"] is False
    assert body["origin"] is None
    assert body["wallets"] == []
    assert body["transactions"] == []
    assert body["findings"] == []
    assert body["summary"] == {
        "total_wallets": 0,
        "total_transactions": 0,
        "total_funded_edges": 0,
        "max_hop": 0,
        "truncation_findings": 0,
        "finding_count": 0,
    }
    assert reader.writes_attempted == 0


def test_crypto_trace_missing_case_is_404() -> None:
    """A missing case is a 404 (consistent with the other case reads), not an empty 200."""
    case, rows = build_rows()
    client, _, _ = make_client(case=case, rows=rows)
    assert client.get("/cases/999999/crypto").status_code == 404


def test_main_graph_excludes_trace_but_crypto_endpoint_still_returns_it() -> None:
    """The main correlation graph drops the fund-flow trace (Wallet/Transaction entities and any
    edge touching one), while the SAME rows still read back IN FULL via /crypto — proving this is a
    presentation-scope READ FILTER, not a deletion (R3 append-only). One store feeds both endpoints.
    """
    case, rows = _crypto_case()
    client, reader, _ = make_client(case=case, rows=rows)

    graph = client.get(f"/cases/{_CASE}/graph").json()
    node_types = {n["entity_type"] for n in graph["nodes"]}
    assert "Wallet" not in node_types
    assert "Transaction" not in node_types
    # The lone non-crypto entity in this fixture (a Domain) is what remains.
    assert node_types == {"Domain"}
    # No dangling edges: every edge endpoint is a present node. The FUNDED (Wallet→Wallet) edges are
    # dropped because both endpoints were excluded.
    node_ids = {n["entity_id"] for n in graph["nodes"]}
    for edge in graph["edges"]:
        assert edge["source_entity_id"] in node_ids
        assert edge["target_entity_id"] in node_ids

    # The Crypto section is untouched: the full trace still reads back via its own endpoint.
    crypto = client.get(f"/cases/{_CASE}/crypto").json()
    assert crypto["present"] is True
    assert len(crypto["wallets"]) == 3
    assert len(crypto["transactions"]) == 2

    # Nothing was deleted: the Wallet/Transaction rows are still in the entity store (query it
    # directly). The graph filter changes what is SURFACED, never what is STORED.
    stored = reader._rows[Entity]
    assert sum(1 for e in stored if e.entity_type == "Wallet") == 4  # 3 traced + 1 standalone
    assert sum(1 for e in stored if e.entity_type == "Transaction") == 2
    assert reader.writes_attempted == 0


def test_adding_crypto_route_does_not_add_a_write_route() -> None:
    """The crypto GET is not a write: the API keeps EXACTLY its four intentional writes."""
    case, rows = _crypto_case()
    client, _, _ = make_client(case=case, rows=rows)
    app = client.app

    writes = {r.path for r in state_changing_routes(app)}
    assert writes == {
        "/cases/{case_id}/suggestions/{suggestion_id}/review",
        "/cases/promote",
        "/cases",
        "/cases/{case_id}/evidence",
    }

    crypto_routes = [r for r in route_inventory(app) if r.path == "/cases/{case_id}/crypto"]
    assert len(crypto_routes) == 1
    assert crypto_routes[0].state_changing is False
    assert crypto_routes[0].methods == ("GET",)
