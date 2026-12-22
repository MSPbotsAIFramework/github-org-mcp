"""Guard / client behaviour of the generated GitHub tools: org binding, retries, redaction, default-off registration."""
import httpx
import pytest

from github_org_mcp.api_client import GitHubError
from github_org_mcp.config import Settings
from github_org_mcp.generated_client import GeneratedClient, redact
from github_org_mcp.server import create_mcp_server


def _client(handler):
    c = GeneratedClient("tok", "Acme", "https://api.github.com")
    orig = httpx.AsyncClient

    class _C(orig):
        def __init__(self, *a, **kw):
            super().__init__(*a, transport=httpx.MockTransport(handler), **kw)

    return c, _C


@pytest.mark.asyncio
@pytest.mark.parametrize("path", [
    "/orgs/other/members", "/repos/other/r/issues", "/repos/other", "/orgs/other", "/enterprises/e/audit-log", "/enterprises/acme/settings/billing/usage"])
async def test_foreign_scope_rejected_without_request(monkeypatch, path):
    calls = []
    c, C = _client(lambda req: calls.append(req) or httpx.Response(200, json={}))
    monkeypatch.setattr(httpx, "AsyncClient", C)
    with pytest.raises(GitHubError) as e:
        await c.request("GET", path)
    assert e.value.status_code == 403 and not calls


@pytest.mark.asyncio
async def test_bound_org_case_insensitive_and_headers(monkeypatch):
    seen = []
    c, C = _client(lambda req: seen.append(req) or httpx.Response(200, json=[{"login": "a"}]))
    monkeypatch.setattr(httpx, "AsyncClient", C)
    assert await c.request("GET", "/repos/acme/r/issues", params={"state": "open"}) == [{"login": "a"}]
    r = seen[0]
    assert r.headers["authorization"] == "Bearer tok" and r.headers["x-github-api-version"] == "2022-11-28"
    assert r.url.params["state"] == "open"


@pytest.mark.asyncio
async def test_write_not_retried_on_5xx_but_read_is(monkeypatch):
    n = {"c": 0}

    def h(req):
        n["c"] += 1
        return httpx.Response(502, json={"message": "bad gateway"})

    c, C = _client(h)
    monkeypatch.setattr(httpx, "AsyncClient", C)
    monkeypatch.setattr("asyncio.sleep", lambda *_: _noop())
    with pytest.raises(GitHubError):
        await c.request("POST", "/repos/acme/r/issues", json_body={"title": "x"})
    assert n["c"] == 1
    n["c"] = 0
    with pytest.raises(GitHubError):
        await c.request("GET", "/repos/acme/r/issues")
    assert n["c"] == 4


async def _noop():
    return None


def test_redaction():
    out = redact({"secret": "abc", "token": "t", "number": 1, "secret_type": "x", "config": {"secret": "********", "url": "u"},
                  "items": [{"password": "p"}]})
    assert out["secret"] == "[redacted]" and out["token"] == "[redacted]" and out["secret_type"] == "x"
    assert out["config"] == {"secret": "********", "url": "u"} and out["items"][0]["password"] == "[redacted]"


@pytest.mark.asyncio
async def test_generated_tools_off_by_default_and_on_with_grant():
    s = Settings(auth_mode="env", github_token="t", github_org="acme", mcp_transport="stdio")
    names = {t.name for t in await create_mcp_server(s).list_tools()}
    assert names and not any(n.startswith("github_repos_") for n in names)
    on = {t.name for t in await create_mcp_server(s, check_grant=lambda n: False).list_tools()}
    assert any(n.startswith("github_repos_") for n in on) and names <= on
