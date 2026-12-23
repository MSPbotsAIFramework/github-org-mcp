import sys

from .config import get_settings
from .server import GitHubGatewayMiddleware, create_mcp_server
from .tools import explicit


def _build_http_app(mcp, settings):
    """Wrap the FastMCP Starlette app with a /health route and optional gateway middleware."""
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.routing import Mount, Route

    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "transport": "http", "auth_mode": settings.auth_mode})

    mcp_app = mcp.streamable_http_app()  # Starlette app owning the session-manager lifespan
    if settings.auth_mode == "gateway":
        mounted = GitHubGatewayMiddleware(mcp_app, settings)
    else:
        mounted = mcp_app

    # Mount() does NOT run a sub-app's lifespan, so the streamable-http session
    # manager's task group would never start ("Task group is not initialized").
    # Propagate the MCP app's lifespan to the outer app explicitly.
    return Starlette(
        routes=[Route("/health", health), Mount("/", app=mounted)],
        lifespan=lambda app: mcp_app.router.lifespan_context(app),
    )


def main() -> None:
    settings = get_settings()
    mcp = create_mcp_server(settings, check_grant=explicit.opened)

    if settings.mcp_transport == "http":
        import uvicorn

        app = _build_http_app(mcp, settings)

        print(
            f"GitHub Org MCP server listening on "
            f"http://{settings.mcp_http_host}:{settings.mcp_http_port}/mcp",
            file=sys.stderr,
        )
        print(f"Auth mode: {settings.auth_mode}", file=sys.stderr)
        uvicorn.run(app, host=settings.mcp_http_host, port=settings.mcp_http_port)
    else:
        print("GitHub Org MCP server running on stdio", file=sys.stderr)
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
