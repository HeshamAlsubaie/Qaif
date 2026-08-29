"""The ASGI application factory: wire config, session factories, CORS, and error handling.

:func:`create_app` is the composition root. It builds a read session factory (SELECT-only path)
and a write session factory (the single review endpoint) from config — or accepts injected
factories, which the tests use to bind to a rolled-back transaction. It mounts the routes, installs
the local-frontend CORS policy, maps the API's typed errors to clean status codes (404/422 and a
generic, non-leaking 500), and — crucially — asserts at construction that EXACTLY ONE state-changing
route exists (the R6 review). If a future edit adds a second write route, the app refuses to build.
"""

from __future__ import annotations

from fastapi import FastAPI
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from core.db.session import engine_from_url, session_factory
from modules.ingestion.sandbox import TriageClient
from modules.ingestion.wazuh import WazuhModule
from modules.lookup.dispatcher import IocLookupDispatcher

from .config import ApiConfig
from .correlations import CorrelationSource, NullCorrelationSource
from .errors import (
    ActorRequiredError,
    ApproverRequiredError,
    CaseNotFoundError,
    ForbiddenRoleError,
    OpenerRequiredError,
    PromoteError,
    PromoterRequiredError,
    ReadOnlyViolationError,
    SandboxRefusedError,
    SandboxSampleNotFoundError,
    SandboxUnavailableError,
    SuggestionNotFoundError,
)
from .inventory import assert_write_routes
from .routes import router

_TITLE = "QAIF Case API"
_VERSION = "1.0.0"
_DESCRIPTION = (
    "Layer-6 read-only API over an assembled forensic case. Read-only except a single audited "
    "endpoint that records a human's review decision on an AI suggestion (R6)."
)


def _install_error_handlers(app: FastAPI) -> None:
    async def not_found(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    async def unprocessable(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    async def bad_request(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    async def forbidden(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": str(exc)})

    async def bad_gateway(request: Request, exc: Exception) -> JSONResponse:
        # An EXTERNAL dependency (the Triage sandbox) is down/unconfigured — an honest upstream
        # failure, never our bug. The detail is key-redacted by the client, so surfacing it is safe.
        return JSONResponse(status_code=502, content={"detail": str(exc)})

    async def internal(request: Request, exc: Exception) -> JSONResponse:
        # Never leak internals: a bug — including a read-path write attempt — is a generic 500.
        return JSONResponse(status_code=500, content={"detail": "internal server error"})

    app.add_exception_handler(CaseNotFoundError, not_found)
    app.add_exception_handler(SuggestionNotFoundError, not_found)
    app.add_exception_handler(SandboxSampleNotFoundError, not_found)
    app.add_exception_handler(ApproverRequiredError, unprocessable)
    app.add_exception_handler(PromoterRequiredError, unprocessable)
    app.add_exception_handler(OpenerRequiredError, unprocessable)
    app.add_exception_handler(ActorRequiredError, unprocessable)
    app.add_exception_handler(ForbiddenRoleError, forbidden)
    app.add_exception_handler(SandboxRefusedError, forbidden)
    app.add_exception_handler(SandboxUnavailableError, bad_gateway)
    app.add_exception_handler(PromoteError, bad_request)
    app.add_exception_handler(ReadOnlyViolationError, internal)
    app.add_exception_handler(Exception, internal)


def create_app(
    *,
    config: ApiConfig | None = None,
    read_session_factory: object | None = None,
    write_session_factory: object | None = None,
    correlation_source: CorrelationSource | None = None,
    lookup_dispatcher: IocLookupDispatcher | None = None,
    wazuh_module: WazuhModule | None = None,
    sandbox_client: TriageClient | None = None,
) -> FastAPI:
    """Build the ASGI app. Injected factories/source override those derived from ``config``.

    ``config`` defaults to :meth:`ApiConfig.from_env`. Session factories are built from the config's
    read/write database URLs when not injected; when a URL is absent and no factory is injected, the
    corresponding ``app.state`` slot is left ``None`` (valid for tests that override the session
    dependencies, invalid to actually serve that path).

    ``lookup_dispatcher`` is the case-independent IOC lookup engine for ``POST /lookup``. Tests
    inject one; when ``None``, it is built lazily from the environment on first use (that path does
    OUTBOUND I/O and never touches QAIF state).

    ``wazuh_module`` is the READ-ONLY Wazuh alert feed for ``GET /wazuh/alerts``. Tests inject one;
    when ``None``, it is built lazily from the environment on first use. It only READS alerts from
    the Wazuh Indexer (never writes to Wazuh) and touches no QAIF case/custody/database state.

    ``sandbox_client`` is the Triage client for the PUBLIC free-analysis path
    (``POST /sandbox/submit`` and ``GET /sandbox/report/{sample_id}``). Tests inject one; when
    ``None``, it is built lazily from the environment on first use. That path is public-by-design —
    an arbitrary file dropped for analysis, OUTSIDE any case: it creates NO case, custody, or
    evidence, so it is NOT a case write (the write-route guard stays at four).
    """
    config = config or ApiConfig.from_env()

    app = FastAPI(title=_TITLE, version=_VERSION, description=_DESCRIPTION)
    app.state.config = config
    app.state.read_session_factory = read_session_factory or _factory_or_none(
        config.read_database_url
    )
    app.state.write_session_factory = write_session_factory or _factory_or_none(
        config.write_database_url
    )
    app.state.correlation_source = correlation_source or NullCorrelationSource()
    app.state.lookup_dispatcher = lookup_dispatcher
    app.state.wazuh_module = wazuh_module
    app.state.sandbox_client = sandbox_client

    if config.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(config.cors_origins),
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["*"],
        )

    _install_error_handlers(app)
    app.include_router(router)

    # The whole contract in one line: build fails if the write routes are ever anything other than
    # the two intentional, audited ones (R6 review + promote-to-case).
    assert_write_routes(app)
    return app


def _factory_or_none(url: str | None) -> object | None:
    """A committing session factory for *url*, or ``None`` when no URL is configured."""
    if not url:
        return None
    return session_factory(engine_from_url(url))
