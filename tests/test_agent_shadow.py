"""Tests for the AI shadow agent (modules.agent) — the safety-critical Layer-5 module.

The LLM is MOCKED here (never called). Every boundary the task mandates has a test:

* sanitization: sensitive fields (PII, credential, attacker-description-like text, raw values) are
  fed in and asserted ABSENT from the outbound payload (R9);
* the agent writes ONLY to ai_suggestions — the module has no write path to evidence/custody/
  graph/timeline (asserted behaviourally AND by a source scan) (R6);
* every suggestion is probabilistic, awaits_human_review, machine_inferred, provider-tagged;
* AGENT_LOCAL_ONLY forces the local provider and REFUSES the cloud (no Groq call) (R9);
* a model error / empty response fabricates nothing and does not crash (logged non-event);
* the model's output cannot become a query/command/file-write — no such sink exists (design scan).

Integration (@pytest.mark.integration) runs the REAL agent over a seeded case; co-located.
"""

from __future__ import annotations

import pathlib

import pytest

from modules.agent import (
    PROVIDER_GROQ,
    PROVIDER_OLLAMA,
    AgentConfig,
    AgentSuggestion,
    AiSuggestionStore,
    CaseReader,
    LLMError,
    RawCaseView,
    RawCorrelation,
    RawEdge,
    RawEntity,
    RawTimeline,
    ShadowAgentModule,
    build_provider,
    build_sanitized_summary,
    render_outbound_payload,
)

_CASE = 11

# Sensitive strings that must NEVER cross the network.
_ORG = "AcmeVictimCorpSECRET"
_CREDENTIAL = "admin:SuperSecretPass123"
_EMAIL = "jane.doe@victim.example"
_WALLET = "0xDEADBEEFcafe1234567890abcdef"
_DESCRIPTION = "attacker claims stolen passports and SSNs of named employees"
_SENSITIVE = (_ORG, _CREDENTIAL, _EMAIL, _WALLET, _DESCRIPTION)


# --- fakes -----------------------------------------------------------------


class FakeProvider:
    def __init__(self, *, text: str | None = None, error: Exception | None = None):
        self.provider_name = "fake"
        self.model_name = "fake-model"
        self._text = text
        self._error = error
        self.calls: list[tuple[str, str]] = []

    def generate(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        if self._error is not None:
            raise self._error
        assert self._text is not None
        return self._text


class FakeReader:
    def __init__(self, raw: RawCaseView):
        self._raw = raw

    def read_case(self, case_id: int) -> RawCaseView:
        return self._raw


class FakeRow:
    pass


class FakeSession:
    """Captures added rows and assigns ids on flush (no real DB)."""

    def __init__(self) -> None:
        self.added: list[object] = []
        self._next_id = 0

    def add(self, row: object) -> None:
        self.added.append(row)

    def flush(self) -> None:
        for row in self.added:
            if getattr(row, "id", None) is None:
                self._next_id += 1
                row.id = self._next_id  # type: ignore[attr-defined]


class SpyHttp:
    """A JsonHttpClient stand-in that records the URLs and bodies it is asked to POST."""

    def __init__(self, response: dict | None = None):
        self.urls: list[str] = []
        self.bodies: list[dict] = []
        self._response = response or {"choices": [{"message": {"content": '{"suggestions": []}'}}]}

    def post_json(self, url: str, body: dict, extra_headers: dict | None = None):
        self.urls.append(url)
        self.bodies.append(body)
        return self._response


# --- builders --------------------------------------------------------------


def _raw(*, with_correlation: bool = True) -> RawCaseView:
    entities = (
        RawEntity("s|11|Wallet|w", "Wallet", "strong", "probabilistic", _WALLET, (100,), False, 2),
        RawEntity("w|11|2", "VictimOrg", "weak", "probabilistic", _ORG, (100,), False, 1),
        RawEntity(
            "w|11|3", "LeakedCredential", "strong", "confirmed", _CREDENTIAL, (101,), False, 0
        ),
        RawEntity("w|11|4", "EmailAddress", "strong", "probabilistic", _EMAIL, (), True, 0),
        RawEntity("w|11|5", "Alias", "weak", "probabilistic", _DESCRIPTION, (100,), False, 1),
    )
    edges = (
        RawEdge("FUNDED", "relationship", "probabilistic", "w|11|2", "s|11|Wallet|w"),
        RawEdge("SAME_AS", "same_as", "probabilistic", "w|11|2", "w|11|5"),
    )
    correlations = (
        (
            RawCorrelation(
                "w|11|2", "w|11|5", ("same_as_proximity", "shared_entity"), 2, False, 0.55
            ),
        )
        if with_correlation
        else ()
    )
    return RawCaseView(
        case_id=_CASE,
        entities=entities,
        edges=edges,
        correlations=correlations,
        timeline=RawTimeline(4, {"entity.first_seen": 4}, {"clock_skew": 1}, 1),
        evidence_ids=(100, 101),
    )


def _agent(
    provider: FakeProvider, session: FakeSession, config: AgentConfig | None = None
) -> ShadowAgentModule:
    cfg = config or AgentConfig(provider=PROVIDER_OLLAMA)
    return ShadowAgentModule(FakeReader(_raw()), provider, AiSuggestionStore(session), cfg)


# === R9: sanitization strips sensitive fields ==============================


def test_sanitized_payload_contains_no_sensitive_field() -> None:
    summary, _tokens = build_sanitized_summary(_raw(), AgentConfig(provider=PROVIDER_OLLAMA))
    payload = render_outbound_payload(summary)
    for sensitive in _SENSITIVE:
        assert sensitive not in payload, (
            f"sensitive value leaked into outbound payload: {sensitive!r}"
        )


def test_sanitized_payload_sends_only_types_structure_tokens() -> None:
    summary, tokens = build_sanitized_summary(_raw(), AgentConfig(provider=PROVIDER_OLLAMA))
    payload = render_outbound_payload(summary)
    # It DOES carry the safe structural picture: types, roles, tokens, signal kinds, counts.
    assert "VictimOrg" in payload and "Wallet" in payload  # types are safe
    assert "E1" in payload and "victim-organization" in payload  # tokens + type-derived roles
    assert "shared_entity" in payload and "same_as_proximity" in payload  # signal KINDS
    assert "clock_skew" in payload  # timing shape
    # The tokens map to real node keys SERVER-SIDE only (never in the payload).
    assert all(key not in payload for key in tokens)  # node keys (which embed values) never sent


def test_full_run_outbound_payload_is_sanitized() -> None:
    provider = FakeProvider(text='{"suggestions": [{"lead": "check E1 and E2", "reasoning": "r"}]}')
    session = FakeSession()
    run = _agent(provider, session).suggest_for_case(_CASE)
    # What the provider received + the run's recorded outbound both carry nothing sensitive.
    sent_user = provider.calls[0][1]
    for sensitive in _SENSITIVE:
        assert sensitive not in sent_user
        assert sensitive not in run.outbound_payload


# === R6: writes ONLY to ai_suggestions =====================================


def test_agent_persists_only_ai_suggestion_rows() -> None:
    provider = FakeProvider(
        text='{"suggestions": [{"lead": "look at E1", "reasoning": "hub node"}]}'
    )
    session = FakeSession()
    _agent(provider, session).suggest_for_case(_CASE)
    assert session.added, "a suggestion was persisted"
    # Every row written is an AiSuggestion — nothing else is ever added.
    assert all(type(row).__name__ == "AiSuggestion" for row in session.added)


def test_agent_module_source_has_no_case_write_path() -> None:
    # Structural proof (R5/R6): the module never writes evidence/custody/graph/timeline. Scan the
    # package's own source (excluding tests).
    package = pathlib.Path(_module_dir())
    files = {p.name: p.read_text(encoding="utf-8") for p in package.glob("*.py")}
    source = "\n".join(files.values())
    # No write VERBS anywhere: no graph/timeline mutation, no raw SQL, no custody/audit tables.
    forbidden = (
        "apply_plan",
        "clear_case",
        "clear_all",
        "op.execute",
        "session.execute",
        "chain_of_custody",
        "audit_log",
        "DELETE FROM",
        "UPDATE ",
        ".delete(",
    )
    for token in forbidden:
        assert token not in source, f"agent must have no case-write path; found {token!r}"
    # Every core.db.models import in the package imports ONLY AiSuggestion — never a case model.
    for name, text in files.items():
        for line in text.splitlines():
            if "core.db.models import" in line:
                imported = line.split("import", 1)[1]
                assert imported.strip() == "AiSuggestion", f"{name} imports a case model: {line!r}"
    # The only place that writes at all is store.py, and it adds only AiSuggestion.
    assert "from core.db.models import AiSuggestion" in files["store.py"]
    assert "session.add" not in "\n".join(v for k, v in files.items() if k != "store.py")


def test_store_requires_a_citation_and_stores_nothing_without_one() -> None:
    session = FakeSession()
    store = AiSuggestionStore(session)
    suggestion = AgentSuggestion("lead", "reason", "fake", "fake-model")
    # R6: a citation-free AI output is unstorable — no rows written.
    assert (
        store.persist(
            case_id=_CASE, prompt_hash="h", suggestions=[suggestion], cited_evidence_ids=()
        )
        == ()
    )
    assert session.added == []
    stored = store.persist(
        case_id=_CASE, prompt_hash="h", suggestions=[suggestion], cited_evidence_ids=(100,)
    )
    assert len(stored) == 1 and session.added


# === every suggestion probabilistic / awaits-review / provider-tagged ======


def test_stored_suggestions_are_probabilistic_awaits_review_provider_tagged() -> None:
    provider = FakeProvider(
        text='{"suggestions": [{"lead": "trace E1 funding", "reasoning": "shared wallet"}]}'
    )
    session = FakeSession()
    run = _agent(provider, session, AgentConfig(provider=PROVIDER_OLLAMA)).suggest_for_case(_CASE)
    assert run.stored and not run.error
    row = session.added[0]
    assert row.output_type == "probabilistic"  # R4
    assert row.machine_inferred is True  # R6
    assert row.status == "pending"  # awaits human review (R6)
    assert row.provider == "fake" and row.model_name == "fake-model"  # provider-tagged
    assert row.reasoning == "shared wallet"  # the model's stated reasoning (Boundary 4)
    assert list(row.cited_evidence_ids) == [100, 101]  # grounded in real evidence


def test_agent_suggestion_rejects_confirmed_or_non_ai() -> None:
    with pytest.raises(ValueError, match="ALWAYS probabilistic"):
        AgentSuggestion("l", "r", "p", "m", output_type="confirmed")
    with pytest.raises(ValueError, match="awaits human review"):
        AgentSuggestion("l", "r", "p", "m", awaits_human_review=False)
    with pytest.raises(ValueError, match="non-empty lead"):
        AgentSuggestion("  ", "r", "p", "m")


# === R9: AGENT_LOCAL_ONLY forces local and refuses cloud ===================


def test_local_only_config_refuses_cloud_provider() -> None:
    with pytest.raises(ValueError, match="refusing"):
        AgentConfig(provider=PROVIDER_GROQ, local_only=True)


def test_from_env_local_only_forces_ollama(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_LOCAL_ONLY", "true")
    monkeypatch.setenv("AGENT_PROVIDER", "groq")  # even asking for groq...
    config = AgentConfig.from_env()
    assert config.provider == PROVIDER_OLLAMA and config.local_only is True  # ...is forced local
    assert config.is_cloud is False


def test_build_provider_never_returns_cloud_when_local_only() -> None:
    config = AgentConfig(provider=PROVIDER_OLLAMA, local_only=True)
    spy = SpyHttp()
    provider = build_provider(config, http=spy)  # type: ignore[arg-type]
    assert provider.provider_name == PROVIDER_OLLAMA
    provider.generate("sys", "user")
    # The ONLY host contacted is the local Ollama endpoint — never api.groq.com.
    assert all("api.groq.com" not in url for url in spy.urls)
    assert any("localhost" in url or "127.0.0.1" in url for url in spy.urls)


def test_groq_provider_requires_a_key() -> None:
    with pytest.raises(LLMError, match="GROQ_API_KEY"):
        build_provider(AgentConfig(provider=PROVIDER_GROQ, groq_api_key=None))


def test_build_groq_provider_targets_the_groq_endpoint_with_bearer() -> None:
    spy = SpyHttp()
    config = AgentConfig(provider=PROVIDER_GROQ, groq_api_key="k")  # pragma: allowlist secret
    provider = build_provider(config, http=spy)  # type: ignore[arg-type]
    assert provider.provider_name == PROVIDER_GROQ
    provider.generate("sys", "user")
    assert any("api.groq.com" in url and url.endswith("/chat/completions") for url in spy.urls)


class _BadHttp:
    def __init__(self, response=None, error=None):
        self._response = response
        self._error = error

    def post_json(self, url, body, extra_headers=None):
        if self._error is not None:
            raise self._error
        return self._response


def test_provider_maps_transport_failure_and_bad_shapes_to_llm_error() -> None:
    from modules.agent.provider import OpenAiCompatibleProvider
    from modules.analysis.crypto.errors import DataSourceError

    def _provider(http):
        return OpenAiCompatibleProvider(
            provider_name="fake", base_url="http://x/v1", model_name="m", api_key=None, http=http
        )

    with pytest.raises(LLMError, match="request failed"):
        _provider(_BadHttp(error=DataSourceError("boom"))).generate("s", "u")  # type: ignore[arg-type]
    with pytest.raises(LLMError, match="non-object"):
        _provider(_BadHttp(response="notdict")).generate("s", "u")  # type: ignore[arg-type]
    with pytest.raises(LLMError, match="no choices"):
        _provider(_BadHttp(response={"choices": []})).generate("s", "u")  # type: ignore[arg-type]
    with pytest.raises(LLMError, match="no message content"):
        _provider(_BadHttp(response={"choices": [{"message": {}}]})).generate("s", "u")  # type: ignore[arg-type]


# === model deprecation (Groq churns models) -> CLEAR, LOUD operator error ===


def test_default_groq_model_is_current_and_env_overridable(monkeypatch: pytest.MonkeyPatch) -> None:
    from modules.agent.config import DEFAULT_GROQ_MODEL

    # The old default (llama-3.3-70b-versatile) was decommissioned; the new default is active.
    assert DEFAULT_GROQ_MODEL == "openai/gpt-oss-120b"
    # A future deprecation must be a config change, not a code change — GROQ_MODEL overrides it.
    for key in ("AGENT_PROVIDER", "AGENT_LOCAL_ONLY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GROQ_MODEL", "some/next-model")
    assert AgentConfig.from_env().groq_model == "some/next-model"


def test_provider_raises_clear_error_when_model_is_deprecated() -> None:
    from modules.agent import ModelDeprecatedError
    from modules.agent.provider import OpenAiCompatibleProvider
    from modules.analysis.crypto.errors import DataSourceError

    provider = OpenAiCompatibleProvider(
        provider_name="groq",
        base_url="https://api.groq.com/openai/v1",
        model_name="llama-3.3-70b-versatile",
        api_key="k",
        http=_BadHttp(  # pragma: allowlist secret
            error=DataSourceError(
                "HTTP 404 reading https://api.groq.com/openai/v1/chat/completions: "
                "HTTP Error 404: Not Found"
            )
        ),  # type: ignore[arg-type]
    )
    with pytest.raises(ModelDeprecatedError) as excinfo:
        provider.generate("s", "u")
    message = str(excinfo.value)
    assert "llama-3.3-70b-versatile" in message  # names the dead model
    assert "NO LONGER SERVED" in message
    assert "GROQ_MODEL" in message  # tells the operator exactly how to fix it


def test_provider_deprecation_detected_from_body_error_code() -> None:
    # Even if the client surfaces the JSON body code rather than "HTTP 404", it is caught.
    from modules.agent import ModelDeprecatedError
    from modules.agent.provider import OpenAiCompatibleProvider
    from modules.analysis.crypto.errors import DataSourceError

    provider = OpenAiCompatibleProvider(
        provider_name="groq",
        base_url="https://api.groq.com/openai/v1",
        model_name="dead-model",
        api_key="k",
        http=_BadHttp(
            error=DataSourceError("model_decommissioned: the model ...")
        ),  # pragma: allowlist secret  # type: ignore[arg-type]
    )
    with pytest.raises(ModelDeprecatedError, match="dead-model"):
        provider.generate("s", "u")


# === json_mode: structured output forced at the API level ==================


def test_groq_json_mode_requests_structured_json_output() -> None:
    spy = SpyHttp()
    config = AgentConfig(
        provider=PROVIDER_GROQ, groq_api_key="k", json_mode=True
    )  # pragma: allowlist secret
    provider = build_provider(config, http=spy)  # type: ignore[arg-type]
    provider.generate("sys", "user asking for a json object")
    # The request CONSTRAINS the model to a JSON object (json_mode), not a plain prompt hint.
    assert spy.bodies[0]["response_format"] == {"type": "json_object"}


def test_json_mode_off_sends_no_response_format() -> None:
    spy = SpyHttp()
    config = AgentConfig(
        provider=PROVIDER_GROQ, groq_api_key="k", json_mode=False
    )  # pragma: allowlist secret
    build_provider(config, http=spy).generate("sys", "user")  # type: ignore[arg-type]
    assert "response_format" not in spy.bodies[0]


def test_json_mode_falls_back_cleanly_when_provider_rejects_the_param() -> None:
    from modules.agent.provider import JSON_OBJECT_RESPONSE_FORMAT, OpenAiCompatibleProvider
    from modules.analysis.crypto.errors import DataSourceError

    class _RejectsFormatHttp:
        """400s when response_format is present (older backend), succeeds on a plain call."""

        def __init__(self):
            self.bodies: list[dict] = []

        def post_json(self, url, body, extra_headers=None):
            self.bodies.append(body)
            if "response_format" in body:
                raise DataSourceError(
                    "HTTP 400 reading .../chat/completions: HTTP Error 400: Bad Request"
                )
            return {"choices": [{"message": {"content": '{"suggestions": [{"lead": "x"}]}'}}]}

    http = _RejectsFormatHttp()
    provider = OpenAiCompatibleProvider(
        provider_name="ollama",
        base_url="http://localhost:11434/v1",
        model_name="m",
        api_key=None,
        http=http,
        response_format=JSON_OBJECT_RESPONSE_FORMAT,  # type: ignore[arg-type]
    )
    # It does NOT crash — it retries WITHOUT the param and returns the content.
    content = provider.generate("sys", "user")
    assert "suggestions" in content
    assert "response_format" in http.bodies[0]  # first attempt used it...
    assert "response_format" not in http.bodies[1]  # ...fallback dropped it


def test_agent_parses_a_bare_json_array_response() -> None:
    # The model sometimes returns a bare array instead of {"suggestions": [...]}.
    provider = FakeProvider(text='[{"lead": "trace E1", "reasoning": "hub"}, {"lead": "check E2"}]')
    session = FakeSession()
    run = _agent(provider, session).suggest_for_case(_CASE)
    assert len(run.stored) == 2 and not run.error  # both entries parsed and persisted


def test_config_json_mode_default_on_and_env_overridable(monkeypatch: pytest.MonkeyPatch) -> None:
    assert AgentConfig(provider=PROVIDER_OLLAMA).json_mode is True
    for key in ("AGENT_PROVIDER", "AGENT_LOCAL_ONLY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AGENT_JSON_MODE", "false")
    assert AgentConfig.from_env().json_mode is False


def test_agent_surfaces_model_deprecation_loudly_no_fabrication() -> None:
    from modules.agent import ModelDeprecatedError

    class _DeadModelProvider:
        provider_name = "groq"
        model_name = "llama-3.3-70b-versatile"

        def generate(self, system: str, user: str) -> str:
            raise ModelDeprecatedError(
                "groq model 'llama-3.3-70b-versatile' is NO LONGER SERVED ... set GROQ_MODEL ..."
            )

    session = FakeSession()
    agent = ShadowAgentModule(
        FakeReader(_raw()),
        _DeadModelProvider(),
        AiSuggestionStore(session),
        AgentConfig(provider=PROVIDER_OLLAMA),
    )
    run = agent.suggest_for_case(_CASE)  # does NOT raise (no bare crash)
    assert run.stored == () and session.added == []  # no fabricated suggestion, nothing written
    assert "NO LONGER SERVED" in (run.error or "")  # clear operator-facing error surfaced
    assert "GROQ_MODEL" in (run.error or "")
    assert "llama-3.3-70b-versatile" in (run.error or "")  # names the dead model


# === model failure / empty -> no fabrication, no crash =====================


def test_model_error_produces_no_suggestion_and_does_not_crash() -> None:
    provider = FakeProvider(error=LLMError("groq 500"))
    session = FakeSession()
    run = _agent(provider, session).suggest_for_case(_CASE)
    assert run.stored == () and run.error is not None
    assert session.added == []  # nothing fabricated, nothing written


def test_empty_or_garbage_response_fabricates_nothing() -> None:
    for text in ("", "I cannot help with that.", "{not json", '{"suggestions": []}'):
        provider = FakeProvider(text=text)
        session = FakeSession()
        run = _agent(provider, session).suggest_for_case(_CASE)
        assert run.stored == () and session.added == []


def test_no_evidence_to_cite_stores_nothing_r6() -> None:
    provider = FakeProvider(text='{"suggestions": [{"lead": "x", "reasoning": "y"}]}')
    session = FakeSession()
    reader = FakeReader(RawCaseView(case_id=_CASE, evidence_ids=()))  # no evidence
    agent = ShadowAgentModule(
        reader, provider, AiSuggestionStore(session), AgentConfig(provider=PROVIDER_OLLAMA)
    )
    run = agent.suggest_for_case(_CASE)
    assert run.stored == () and "no evidence to cite" in (run.error or "")
    assert session.added == []


# === the model's output cannot become a query/command/file-write ===========


def test_no_dangerous_sink_for_model_output() -> None:
    package = pathlib.Path(_module_dir())
    source = "\n".join(p.read_text(encoding="utf-8") for p in package.glob("*.py"))
    # The model's completion flows ONLY into json parsing -> dataclasses -> ai_suggestions INSERT.
    # There is no eval/exec/subprocess/os.system/dynamic-SQL sink anywhere in the module.
    for sink in (
        "eval(",
        "exec(",
        "subprocess",
        "os.system",
        "Popen",
        "session.execute",
        "__import__",
    ):
        assert sink not in source, f"the agent must have no {sink!r} sink for model output"


def test_max_suggestions_cap_is_respected() -> None:
    entries = ", ".join(f'{{"lead": "L{i}", "reasoning": "r"}}' for i in range(20))
    provider = FakeProvider(text=f'{{"suggestions": [{entries}]}}')
    session = FakeSession()
    config = AgentConfig(provider=PROVIDER_OLLAMA, max_suggestions=3)
    run = ShadowAgentModule(
        FakeReader(_raw()), provider, AiSuggestionStore(session), config
    ).suggest_for_case(_CASE)
    assert len(run.stored) == 3  # capped


def test_response_with_code_fence_is_parsed() -> None:
    provider = FakeProvider(text='```json\n{"suggestions": [{"lead": "L", "reasoning": "r"}]}\n```')
    session = FakeSession()
    run = _agent(provider, session).suggest_for_case(_CASE)
    assert len(run.stored) == 1


# === config validation =====================================================


def test_config_rejects_invalid_provider_and_temperature() -> None:
    with pytest.raises(ValueError, match="provider must be one of"):
        AgentConfig(provider="openai")
    with pytest.raises(ValueError, match="temperature"):
        AgentConfig(provider=PROVIDER_OLLAMA, temperature=5.0)


def _module_dir() -> str:
    import modules.agent

    return str(pathlib.Path(modules.agent.__file__).parent)


# === CaseReader over real 4.1/4.2 read paths (read-only) ===================


def test_case_reader_summarizes_graph_timeline_correlations() -> None:
    from datetime import UTC, datetime

    from modules.correlation.graph import EdgeSpec, GraphPlan, InMemoryGraphBackend, NodeSpec
    from modules.correlation.timeline import StaticTimelineSource, TimelineConfig
    from modules.correlation.timeline import make_event as _make_event

    def node(key, etype, ident, value, pg, evidence):
        return NodeSpec(
            key=key,
            case_id=_CASE,
            entity_type=etype,
            identity_class=ident,
            tier="probabilistic",
            value=value,
            normalized_value=value.lower(),
            confidence=0.5,
            source_modules=("m",),
            pg_entity_ids=pg,
            evidence_ids=evidence,
            provenance=(),
        )

    backend = InMemoryGraphBackend()
    backend.ensure_schema()
    backend.apply_plan(
        GraphPlan(
            case_id=_CASE,
            nodes=(
                node("s|11|Wallet|w", "Wallet", "strong", "0xW", (9,), (100,)),
                node("w|11|2", "VictimOrg", "weak", "Alpha", (2,), (100,)),
                node("w|11|3", "VictimOrg", "weak", "Beta", (3,), (101,)),
            ),
            edges=(
                EdgeSpec(
                    "e1",
                    _CASE,
                    "FUNDED",
                    "relationship",
                    "probabilistic",
                    "w|11|2",
                    "s|11|Wallet|w",
                    evidence_id=100,
                    pg_relationship_id=1,
                ),
                EdgeSpec(
                    "e2",
                    _CASE,
                    "FUNDED",
                    "relationship",
                    "probabilistic",
                    "w|11|3",
                    "s|11|Wallet|w",
                    evidence_id=101,
                    pg_relationship_id=2,
                ),
            ),
        )
    )
    tlc = TimelineConfig()
    events = (
        _make_event(
            case_id=_CASE,
            utc=datetime(2026, 1, 1, 10, tzinfo=UTC),
            raw_original_tz="UTC",
            source_module="analysis.crypto",
            event_kind="entity.first_seen",
            source_row_id=2,
            entity_ids=(2,),
            attributes=None,
            config=tlc,
        ),
        _make_event(
            case_id=_CASE,
            utc=datetime(2026, 1, 1, 10, tzinfo=UTC),
            raw_original_tz="unknown",
            source_module="ingestion.darkweb",
            event_kind="entity.first_seen",
            source_row_id=3,
            entity_ids=(3,),
            attributes=None,
            config=tlc,
        ),
    )
    reader = CaseReader(backend, StaticTimelineSource(*events), timeline_config=tlc)
    raw = reader.read_case(_CASE)
    assert len(raw.entities) == 3
    wallet = next(e for e in raw.entities if e.entity_type == "Wallet")
    assert wallet.degree == 2  # two funders
    assert raw.correlations, "the two funders sharing the wallet were correlated"
    assert raw.timeline.event_count == 2 and raw.timeline.assumed_tz_count == 1
    assert set(raw.evidence_ids) == {100, 101}
