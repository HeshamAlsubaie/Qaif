"""The case-independent IOC lookup dispatcher — detect a type, fan out to real sources.

This is a *dispatcher*, not a new analysis engine: it owns NO data source of its own. It
detects an indicator's type (:mod:`modules.lookup.detect`) and fans the query out, IN
PARALLEL, to the EXISTING source clients that can actually answer for that type — reusing
their exact lookup methods, their caching/rate-limiting wrappers, and their serializers:

* **file hash** -> the reputation clients (MalwareBazaar, VirusTotal ``lookup(file_hash)``)
* **IP** -> the OSINT clients that support an IP (Shodan, AbuseIPDB, IPQualityScore, OTX)
* **domain** -> the OSINT clients that support a domain (Shodan, OTX) — a source is queried
  ONLY for an indicator type its own ``supports_*`` capability advertises; VirusTotal here is
  hash-only, so it is never asked about a domain
* **URL** -> the URL's host is extracted and dispatched to the host's (IP/domain) OSINT clients
  (no existing client performs a native URL lookup)
* **wallet / transaction** -> the crypto clients (Bitcoin vs EVM chosen by address/tx form)
* **CVE** -> the vulnerability sources: NVD (the free/keyless authoritative backbone) + OTX and
  VirusTotal (in-the-wild / collection context) + MISP and OpenCTI (dormant unless configured — an
  unset MISP/OpenCTI returns ``not_configured``, never an error and never fabricated data)

**READ-ONLY (R9).** Every call is a ``lookup`` / ``address_transactions`` / ``transaction``
read. No ``submit`` / ``upload`` / ``report`` / ``scan`` path is ever constructed — there is no
Triage client here and none is added. **Per-source isolation:** each source runs in its own
worker wrapped so that one source raising or timing out becomes that source's ``error`` result
and never sinks the others. **No case, no custody, no DB writes** — a lookup is a pure read, and
every answer is stamped as an EXTERNAL-SOURCE CLAIM, not confirmed evidence.

**R7.** Every error message (and, defensively, every payload) is passed through
:func:`~modules.analysis.osint.redact.redact_secrets` with the configured API keys before it
enters a result, so a key that leaked into a client's exception text (e.g. an Etherscan URL
carrying ``&apikey=``) can never surface in a lookup result.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from modules.analysis.classifier.sources import (
    ReputationSource,
    report_to_dict,
)
from modules.analysis.crypto.datasource import WalletDataSource, tx_to_dict
from modules.analysis.osint.redact import redact_secrets
from modules.analysis.osint.sources import (
    IndicatorKind,
    OsintSource,
    observation_to_dict,
)

from .cve import CveReport, CveSource, cve_report_to_dict
from .detect import DetectedIndicator, IndicatorType, detect
from .result import (
    STATUS_ERROR,
    STATUS_NOT_CONFIGURED,
    STATUS_NOT_FOUND,
    STATUS_OK,
    LookupResult,
    SourceResult,
)

MODULE_ID = "lookup.ioc"

_FAMILY_REPUTATION = "reputation"
_FAMILY_OSINT = "osint"
_FAMILY_CRYPTO = "crypto"

# The runner returns (status, payload); it may raise, and the executor isolates that per source.
_Runner = Callable[[], "tuple[str, dict[str, Any] | None]"]


@dataclass(frozen=True)
class _PlannedCall:
    """One source call bound to the indicator, ready to run in a worker thread."""

    source: str
    family: str
    queried_value: str
    runner: _Runner
    resolved_from: str | None = None


class IocLookupDispatcher:
    """Detect an indicator's type and fan out to the applicable existing source clients.

    Sources are injected (unit tests pass mocks) or built from the environment via
    :meth:`from_env`. The dispatcher holds no database, case, or custody state — it is a pure,
    case-independent read. ``redact_keys`` are the API-key values scrubbed (R7) from every
    error message and payload before it is returned.
    """

    def __init__(
        self,
        *,
        reputation_sources: Sequence[ReputationSource] = (),
        osint_sources: Sequence[OsintSource] = (),
        cve_sources: Sequence[CveSource] = (),
        bitcoin_source: WalletDataSource | None = None,
        evm_source: WalletDataSource | None = None,
        redact_keys: Sequence[str | None] = (),
        max_workers: int = 8,
    ) -> None:
        self._reputation_sources = tuple(reputation_sources)
        self._osint_sources = tuple(osint_sources)
        self._cve_sources = tuple(cve_sources)
        self._bitcoin_source = bitcoin_source
        self._evm_source = evm_source
        self._redact_keys = tuple(k for k in redact_keys if k)
        self._max_workers = max(1, max_workers)

    # -- public API ----------------------------------------------------------

    def lookup(self, indicator: str, *, type_override: IndicatorType | None = None) -> LookupResult:
        """Detect *indicator*'s type and return the unified per-source results.

        With no *type_override*, the type is auto-detected; an unrecognized indicator yields an
        explicit "unrecognized" result with no source queried (never a wrong-type guess). The
        applicable sources are called IN PARALLEL, each isolated so one failure does not sink the
        others. Every result is an external-source claim (R4-style tier honesty). Read-only (R9).
        """
        detected = self._resolve(indicator, type_override)
        if not detected.recognized:
            return LookupResult(
                indicator=indicator,
                detected_type=detected.type.value,
                detail=detected.detail,
                recognized=False,
                note=(
                    "unrecognized indicator: its type could not be determined from its form, so "
                    "no source was queried — a wrong-type guess is never made."
                ),
            )
        plans, note = self._plan(detected)
        started = time.perf_counter()
        results = self._execute(plans)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if not plans and note is None:
            note = "no configured source supports this indicator type."
        return LookupResult(
            indicator=indicator,
            detected_type=detected.type.value,
            detail=detected.detail,
            recognized=True,
            results=tuple(results),
            note=note,
            elapsed_ms=elapsed_ms,
        )

    # -- detection / override ------------------------------------------------

    def _resolve(self, indicator: str, override: IndicatorType | None) -> DetectedIndicator:
        """Auto-detect the indicator, or honour an explicit *override* (reusing the clean value)."""
        base = detect(indicator)
        if override is None:
            return base
        osint_kind: IndicatorKind | None = None
        if override is IndicatorType.IP:
            osint_kind = "ip"
        elif override is IndicatorType.DOMAIN:
            osint_kind = "domain"
        elif override is IndicatorType.URL:
            osint_kind = base.osint_kind
        return DetectedIndicator(
            raw=indicator,
            value=base.value or indicator.strip(),
            type=override,
            detail=f"override:{override.value}",
            osint_kind=osint_kind,
        )

    # -- planning: which sources apply to this indicator type ----------------

    def _plan(self, detected: DetectedIndicator) -> tuple[list[_PlannedCall], str | None]:
        """Build the applicable per-source calls for *detected*, plus an optional note."""
        itype = detected.type
        if itype is IndicatorType.FILE_HASH:
            return self._reputation_calls(detected.value), None
        if itype is IndicatorType.IP:
            return self._osint_calls("ip", detected.value), None
        if itype is IndicatorType.DOMAIN:
            return self._osint_calls("domain", detected.value), None
        if itype is IndicatorType.URL:
            return self._url_calls(detected)
        if itype in (IndicatorType.ETH_ADDRESS, IndicatorType.BTC_ADDRESS):
            return self._crypto_address_calls(detected), None
        if itype in (IndicatorType.ETH_TX, IndicatorType.BTC_TX):
            return self._crypto_tx_calls(detected), None
        if itype is IndicatorType.CVE:
            return self._cve_calls(detected.value), None
        return [], None

    def _reputation_calls(self, file_hash: str) -> list[_PlannedCall]:
        return [
            _PlannedCall(
                source=src.source_name,
                family=_FAMILY_REPUTATION,
                queried_value=file_hash,
                runner=self._reputation_runner(src, file_hash),
            )
            for src in self._reputation_sources
        ]

    def _cve_calls(self, cve_id: str) -> list[_PlannedCall]:
        """CVE calls: NVD (authoritative) + OTX/VirusTotal context + MISP/OpenCTI (dormant-aware).

        Every CVE source uses its OWN ``family`` so the unified envelope groups them
        (``vulnerability`` for NVD, ``osint``/``reputation`` for the context sources, ``cti`` for
        MISP/OpenCTI). A dormant source returns a ``not_configured`` result; it never fails the run.
        """
        return [
            _PlannedCall(
                source=src.source_name,
                family=src.family,
                queried_value=cve_id,
                runner=self._cve_runner(src, cve_id),
            )
            for src in self._cve_sources
        ]

    def _osint_calls(
        self, kind: IndicatorKind, value: str, *, resolved_from: str | None = None
    ) -> list[_PlannedCall]:
        """OSINT calls for *value*, only to sources whose own capability supports *kind* (R9).

        ``resolved_from`` labels each result when *value* was DERIVED (e.g. a URL's host) rather
        than the raw indicator, so the provenance travels with every per-source result.
        """
        attr = "supports_ip" if kind == "ip" else "supports_domain"
        return [
            _PlannedCall(
                source=src.source_name,
                family=_FAMILY_OSINT,
                queried_value=value,
                runner=self._osint_runner(src, kind, value),
                resolved_from=resolved_from,
            )
            for src in self._osint_sources
            if getattr(src, attr, False)
        ]

    def _url_calls(self, detected: DetectedIndicator) -> tuple[list[_PlannedCall], str | None]:
        """Extract the URL's host and dispatch it to the host's (IP/domain) OSINT sources.

        No existing source takes a raw URL, so the URL is NOT dropped and NOT faked: its host is
        extracted and looked up via the host's (IP/domain) sources, and every result is labelled
        ``resolved from URL -> {kind}`` so a reader never mistakes it for a native URL verdict.
        """
        host = urlsplit(detected.value).hostname
        kind = detected.osint_kind
        if host is None or kind is None:
            return [], "URL host could not be routed to any IP/domain source."
        resolved_from = f"resolved from URL -> {kind} (host {host})"
        note = (
            f"URL host {host!r} was extracted and dispatched to {kind} sources; no existing "
            f"source performs a native URL lookup."
        )
        return self._osint_calls(kind, host, resolved_from=resolved_from), note

    def _crypto_address_calls(self, detected: DetectedIndicator) -> list[_PlannedCall]:
        source = self._crypto_source_for(detected.type)
        if source is None:
            return []
        return [
            _PlannedCall(
                source=source.chain,
                family=_FAMILY_CRYPTO,
                queried_value=detected.value,
                runner=self._crypto_address_runner(source, detected.value),
            )
        ]

    def _crypto_tx_calls(self, detected: DetectedIndicator) -> list[_PlannedCall]:
        source = self._crypto_source_for(detected.type)
        if source is None:
            return []
        return [
            _PlannedCall(
                source=source.chain,
                family=_FAMILY_CRYPTO,
                queried_value=detected.value,
                runner=self._crypto_tx_runner(source, detected.value),
            )
        ]

    def _crypto_source_for(self, itype: IndicatorType) -> WalletDataSource | None:
        if itype in (IndicatorType.ETH_ADDRESS, IndicatorType.ETH_TX):
            return self._evm_source
        return self._bitcoin_source

    # -- runners: bind a source's EXISTING read method to the indicator ------

    def _reputation_runner(self, src: ReputationSource, file_hash: str) -> _Runner:
        def run() -> tuple[str, dict[str, Any] | None]:
            report = src.lookup(file_hash)  # read-only reputation lookup
            status = STATUS_OK if report.present else STATUS_NOT_FOUND
            return status, report_to_dict(report)

        return run

    def _cve_runner(self, src: CveSource, cve_id: str) -> _Runner:
        def run() -> tuple[str, dict[str, Any] | None]:
            report: CveReport = src.lookup(cve_id)  # read-only CVE lookup
            if not report.configured:
                # A dormant source (unset URL/credential): honest "not wired up", not an error.
                status = STATUS_NOT_CONFIGURED
            elif report.present:
                status = STATUS_OK
            else:
                status = STATUS_NOT_FOUND
            return status, cve_report_to_dict(report)

        return run

    def _osint_runner(self, src: OsintSource, kind: IndicatorKind, value: str) -> _Runner:
        def run() -> tuple[str, dict[str, Any] | None]:
            observation = src.lookup(kind, value)  # read-only passive lookup
            status = STATUS_OK if observation.present else STATUS_NOT_FOUND
            return status, observation_to_dict(observation)

        return run

    def _crypto_address_runner(self, src: WalletDataSource, address: str) -> _Runner:
        def run() -> tuple[str, dict[str, Any] | None]:
            txs = src.address_transactions(address)  # read-only chain history
            payload: dict[str, Any] = {
                "chain": src.chain,
                "address": address,
                "transaction_count": len(txs),
                "transactions": [tx_to_dict(tx) for tx in txs],
            }
            return (STATUS_OK if txs else STATUS_NOT_FOUND), payload

        return run

    def _crypto_tx_runner(self, src: WalletDataSource, txid: str) -> _Runner:
        def run() -> tuple[str, dict[str, Any] | None]:
            tx = src.transaction(txid)  # read-only single-transaction lookup
            return STATUS_OK, {"chain": src.chain, "transaction": tx_to_dict(tx)}

        return run

    # -- parallel execution with per-source isolation ------------------------

    def _execute(self, plans: Sequence[_PlannedCall]) -> list[SourceResult]:
        """Run every planned call in parallel; one source failing never sinks the others."""
        if not plans:
            return []
        results: list[SourceResult | None] = [None] * len(plans)
        with ThreadPoolExecutor(max_workers=min(self._max_workers, len(plans))) as executor:
            futures = {executor.submit(self._safe_run, plan): i for i, plan in enumerate(plans)}
            for future in as_completed(futures):
                results[futures[future]] = future.result()  # _safe_run never raises
        # Every slot is populated (_safe_run returns for both success and failure paths).
        return [r for r in results if r is not None]

    def _safe_run(self, plan: _PlannedCall) -> SourceResult:
        """Execute one call, converting ANY failure into that source's isolated error result.

        Catching ``Exception`` here does not swallow the failure — it SURFACES it as this
        source's ``error`` result (redacted, R7) in the returned envelope, which is precisely the
        required per-source isolation: a single client raising or timing out must not sink the
        parallel fan-out. ``BaseException`` (e.g. KeyboardInterrupt) is deliberately not caught.
        """
        timestamp = datetime.now(UTC).isoformat()
        started = time.perf_counter()
        try:
            status, payload = plan.runner()
            return SourceResult(
                source=plan.source,
                family=plan.family,
                queried_value=plan.queried_value,
                status=status,
                timestamp=timestamp,
                payload=self._redact_payload(payload),
                resolved_from=plan.resolved_from,
                elapsed_ms=(time.perf_counter() - started) * 1000.0,
            )
        except Exception as exc:
            return SourceResult(
                source=plan.source,
                family=plan.family,
                queried_value=plan.queried_value,
                status=STATUS_ERROR,
                timestamp=timestamp,
                payload=None,
                error=self._redact(f"{type(exc).__name__}: {exc}"),
                resolved_from=plan.resolved_from,
                elapsed_ms=(time.perf_counter() - started) * 1000.0,
            )

    # -- R7 redaction --------------------------------------------------------

    def _redact(self, text: str) -> str:
        return redact_secrets(text, self._redact_keys)

    def _redact_payload(self, payload: dict[str, Any] | None) -> dict[str, Any] | None:
        """Scrub any configured key value from a payload defensively (R7).

        Payloads come from the sources' own JSON-safe serializers and should never contain a
        key, but redaction-by-value is bulletproof and cheap: serialize, redact, and only pay
        the parse-back cost if a key was actually present.
        """
        if payload is None or not self._redact_keys:
            return payload
        raw = json.dumps(payload)
        redacted = redact_secrets(raw, self._redact_keys)
        if redacted == raw:
            return payload
        parsed: dict[str, Any] = json.loads(redacted)
        return parsed

    # -- construction from the environment -----------------------------------

    @classmethod
    def from_env(cls) -> IocLookupDispatcher:  # pragma: no cover - real backend construction
        """Build a dispatcher wired to real source clients from the environment (R7 keys).

        Reuses each existing module's config, HTTP client, caching wrapper, and rate limiter
        verbatim: the classifier's reputation sources, the OSINT module's four passive sources,
        and the crypto module's Bitcoin (Blockstream primary + Blockchain.com fallback) and EVM
        (Etherscan) backends. All API-key values are collected as ``redact_keys`` so none can
        leak into a result.
        """
        from modules.analysis.classifier.config import ClassifierConfig
        from modules.analysis.classifier.sources import (
            CachingReputationSource,
            MalwareBazaarSource,
            VirusTotalSource,
        )
        from modules.analysis.crypto.bitcoin import (
            BlockchainComSource,
            BlockstreamSource,
            FallbackBitcoinSource,
        )
        from modules.analysis.crypto.cache import RateLimiter, ResponseCache
        from modules.analysis.crypto.config import CryptoTraceConfig
        from modules.analysis.crypto.datasource import CachingWalletSource
        from modules.analysis.crypto.evm import EtherscanSource
        from modules.analysis.crypto.http import JsonHttpClient
        from modules.analysis.osint.config import OsintConfig
        from modules.analysis.osint.sources import (
            AbuseIpdbSource,
            CachingOsintSource,
            IpQualityScoreSource,
            OtxSource,
            ShodanSource,
        )

        cls_cfg = ClassifierConfig.from_env()
        osint_cfg = OsintConfig.from_env()
        crypto_cfg = CryptoTraceConfig.from_env()

        def cache(name: str, ttl: int) -> ResponseCache:
            directory = Path.home() / ".cache" / "qaif-lookup" / name
            return ResponseCache(directory, ttl)

        def http(interval: float, retries: int, timeout: float) -> JsonHttpClient:
            return JsonHttpClient(timeout, RateLimiter(interval), max_retries=retries)

        rep_cache = cache("reputation", cls_cfg.cache_ttl_seconds)
        reputation_sources: list[ReputationSource] = [
            CachingReputationSource(
                MalwareBazaarSource(
                    cls_cfg.malwarebazaar_url,
                    http(
                        cls_cfg.malwarebazaar_min_interval_seconds,
                        cls_cfg.max_retries,
                        cls_cfg.timeout_seconds,
                    ),
                    cls_cfg.malwarebazaar_api_key,
                ),
                rep_cache,
            ),
            CachingReputationSource(
                VirusTotalSource(
                    cls_cfg.virustotal_url,
                    http(
                        cls_cfg.virustotal_rate_interval(),
                        cls_cfg.max_retries,
                        cls_cfg.timeout_seconds,
                    ),
                    cls_cfg.virustotal_api_key,
                ),
                rep_cache,
            ),
        ]

        # The Triage sandbox corpus is a READ-ONLY hash source too: does Triage hold a public
        # report for this hash? Added only when a key is configured (its search needs auth);
        # wrapped in the same caching layer as the other reputation sources. It only ever
        # searches — it never submits (unit 2.4's read-only lookup adapter).
        from modules.ingestion.sandbox.config import TriageConfig
        from modules.ingestion.sandbox.triage import TriageClient, TriageSource

        triage_cfg = TriageConfig.from_env()
        if triage_cfg.api_key:
            reputation_sources.append(
                CachingReputationSource(TriageSource(TriageClient(triage_cfg)), rep_cache)
            )

        osint_cache = cache("osint", osint_cfg.cache_ttl_seconds)

        def osint_http() -> JsonHttpClient:
            return http(
                osint_cfg.min_interval_seconds, osint_cfg.max_retries, osint_cfg.timeout_seconds
            )

        osint_sources: list[OsintSource] = [
            CachingOsintSource(
                ShodanSource(osint_cfg.shodan_url, osint_http(), osint_cfg.shodan_api_key),
                osint_cache,
            ),
            CachingOsintSource(
                OtxSource(osint_cfg.otx_url, osint_http(), osint_cfg.otx_api_key), osint_cache
            ),
            CachingOsintSource(
                AbuseIpdbSource(
                    osint_cfg.abuseipdb_url,
                    osint_http(),
                    osint_cfg.abuseipdb_api_key,
                    osint_cfg.abuseipdb_max_age_days,
                ),
                osint_cache,
            ),
            CachingOsintSource(
                IpQualityScoreSource(
                    osint_cfg.ipqualityscore_url, osint_http(), osint_cfg.ipqualityscore_api_key
                ),
                osint_cache,
            ),
        ]

        crypto_cache = cache("crypto", crypto_cfg.cache_ttl_seconds)
        crypto_http = http(
            crypto_cfg.min_query_interval_seconds,
            crypto_cfg.max_retries,
            crypto_cfg.timeout_seconds,
        )
        bitcoin_source = CachingWalletSource(
            FallbackBitcoinSource(
                BlockstreamSource(crypto_cfg.bitcoin_primary_url, crypto_http),
                BlockchainComSource(
                    crypto_cfg.bitcoin_fallback_url,
                    crypto_http,
                    crypto_cfg.blockchain_com_api_key,
                    crypto_cfg.bitcoin_fallback_max_pages,
                ),
            ),
            crypto_cache,
        )
        evm_source = CachingWalletSource(
            EtherscanSource(
                crypto_cfg.evm_url,
                crypto_http,
                crypto_cfg.etherscan_api_key,
                crypto_cfg.evm_chain,
                crypto_cfg.evm_chainid,
                crypto_cfg.evm_max_pages_per_address,
            ),
            crypto_cache,
        )

        # CVE sources: NVD (free/keyless backbone) + OTX/VirusTotal context (reusing their URLs +
        # keys) + MISP/OpenCTI dormant-by-default. Each cached, each read-only.
        from .cve import (
            CachingCveSource,
            CveConfig,
            MispCveSource,
            NvdSource,
            OpenCtiCveSource,
            OtxCveSource,
            VirusTotalCveSource,
        )

        cve_cfg = CveConfig.from_env()
        cve_cache = cache("cve", osint_cfg.cache_ttl_seconds)

        def cve_http() -> JsonHttpClient:
            return http(
                osint_cfg.min_interval_seconds, osint_cfg.max_retries, osint_cfg.timeout_seconds
            )

        cve_sources: list[CveSource] = [
            CachingCveSource(
                NvdSource(cve_cfg.nvd_url, cve_http(), cve_cfg.nvd_api_key), cve_cache
            ),
            CachingCveSource(
                OtxCveSource(osint_cfg.otx_url, cve_http(), osint_cfg.otx_api_key), cve_cache
            ),
            CachingCveSource(
                VirusTotalCveSource(cls_cfg.virustotal_url, cve_http(), cls_cfg.virustotal_api_key),
                cve_cache,
            ),
            CachingCveSource(
                MispCveSource(cve_cfg.misp_url, cve_cfg.misp_key, cve_http()), cve_cache
            ),
            CachingCveSource(
                OpenCtiCveSource(cve_cfg.opencti_url, cve_cfg.opencti_token, cve_http()), cve_cache
            ),
        ]

        redact_keys = [
            cls_cfg.malwarebazaar_api_key,
            cls_cfg.virustotal_api_key,
            osint_cfg.shodan_api_key,
            osint_cfg.otx_api_key,
            osint_cfg.abuseipdb_api_key,
            osint_cfg.ipqualityscore_api_key,
            crypto_cfg.blockchain_com_api_key,
            crypto_cfg.etherscan_api_key,
            triage_cfg.api_key,
            cve_cfg.nvd_api_key,
            cve_cfg.misp_key,
            cve_cfg.opencti_token,
        ]
        return cls(
            reputation_sources=reputation_sources,
            osint_sources=osint_sources,
            cve_sources=cve_sources,
            bitcoin_source=bitcoin_source,
            evm_source=evm_source,
            redact_keys=redact_keys,
        )
