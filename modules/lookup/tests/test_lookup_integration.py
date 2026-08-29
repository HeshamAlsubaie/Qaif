"""Real-API integration tests for the IOC lookup dispatcher, co-located under the module.

These are collected by ``pytest -m integration`` (globally via ``testpaths``) and by
``pytest modules/lookup -m integration`` (module-scoped). Each drives the REAL dispatcher built
from the environment (:meth:`IocLookupDispatcher.from_env`) against live sources, and is
deselected by default (``-m 'not integration'``) so a normal ``make test`` never hits the network.

They SKIP (never fail) when no relevant API key is set or every live source is unreachable —
so a checkout without secrets, or a sandbox with blocked egress, stays green, while a run with
real keys exercises the live contract:

* the EICAR test-file SHA-256 (a public, universally-known value) through the HASH sources;
* a well-known IP (``LOOKUP_IT_IP``, default a public resolver) through the IP sources.

Each asserts multiple sources answered, per-source isolation held (one source erroring does not
sink the run), every result is stamped external-source-claim, and — R7 — no configured API-key
value appears anywhere in the serialized result.
"""

from __future__ import annotations

import json
import os

import pytest

from modules.lookup import EXTERNAL_CLAIM_TIER, STATUS_OK, IndicatorType, IocLookupDispatcher

# The EICAR antivirus test file's SHA-256 (public knowledge, not a secret — R7).
_EICAR_SHA256 = (
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"  # pragma: allowlist secret
)

_HASH_KEYS = ("VIRUSTOTAL_API_KEY", "MALWAREBAZAAR_API_KEY")
_IP_KEYS = ("SHODAN_API_KEY", "OTX_API_KEY", "ABUSEIPDB_API_KEY", "IPQUALITYSCORE_API_KEY")
# Every key value that could ride in a client's URL/error — used for the R7 leak assertion.
_ALL_KEY_ENV = (
    *_HASH_KEYS,
    *_IP_KEYS,
    "BLOCKCHAIN_COM_API_KEY",
    "ETHERSCAN_API_KEY",
)


def _configured_keys() -> list[str]:
    return [v for name in _ALL_KEY_ENV if (v := os.environ.get(name))]


def _assert_no_key_leak(result_json: str) -> None:
    for secret in _configured_keys():
        assert secret not in result_json, "an API key leaked into a lookup result (R7)"


def _skip_if_all_errored(result: object) -> None:
    results = getattr(result, "results", ())
    if results and all(r.status != STATUS_OK for r in results):
        errs = [r.error for r in results if r.error]
        pytest.skip(f"every live source was unreachable/not-found: {errs}")


@pytest.mark.integration
def test_integration_hash_through_reputation_sources() -> None:
    """The EICAR hash fans out to the live reputation sources; multiple answer, no key leaks."""
    if not any(os.environ.get(k) for k in _HASH_KEYS):
        pytest.skip(f"set one of {_HASH_KEYS} to run the live hash lookup")
    dispatcher = IocLookupDispatcher.from_env()
    result = dispatcher.lookup(_EICAR_SHA256)

    assert result.detected_type == IndicatorType.FILE_HASH.value
    assert {r.family for r in result.results} == {"reputation"}
    assert len(result.results) >= 2, "both reputation sources should be dispatched"
    _skip_if_all_errored(result)
    assert result.sources_with_data, "at least one reputation source should have EICAR"
    for r in result.results:
        assert r.tier == EXTERNAL_CLAIM_TIER and r.confirmed is False
    _assert_no_key_leak(json.dumps(result.to_dict()))
    print(  # noqa: T201 — surfaces live status in `pytest -rP`
        f"\n[live hash] eicar sources_with_data={result.sources_with_data} "
        f"statuses={[(r.source, r.status) for r in result.results]}"
    )


@pytest.mark.integration
def test_integration_ip_through_osint_sources() -> None:
    """A well-known IP fans out to the live OSINT sources; isolation holds, no key leaks."""
    if not any(os.environ.get(k) for k in _IP_KEYS):
        pytest.skip(f"set one of {_IP_KEYS} to run the live IP lookup")
    ip = os.environ.get("LOOKUP_IT_IP", "8.8.8.8")
    dispatcher = IocLookupDispatcher.from_env()
    result = dispatcher.lookup(ip)

    assert result.detected_type == IndicatorType.IP.value
    assert {r.family for r in result.results} == {"osint"}
    assert len(result.results) >= 2, "multiple IP-capable sources should be dispatched"
    _skip_if_all_errored(result)
    assert result.sources_with_data, "at least one OSINT source should return data for the IP"
    # Per-source isolation: whatever any single source did, the run returned a result per source.
    assert len(result.results) == len({r.source for r in result.results})
    for r in result.results:
        assert r.tier == EXTERNAL_CLAIM_TIER and r.confirmed is False
    _assert_no_key_leak(json.dumps(result.to_dict()))
    print(  # noqa: T201
        f"\n[live ip] {ip} sources_with_data={result.sources_with_data} "
        f"statuses={[(r.source, r.status) for r in result.results]}"
    )
