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


# ---- template-aware binding (guard) -------------------------------------------------------------
import json as _json

ORG = "northwind-it"
_REAL = httpx.AsyncClient


class _Rec:
    def __init__(self, members=(), ids=None):
        self.calls, self.members, self.ids = [], {m.lower() for m in members}, ids or {}

    def __call__(self, req):
        self.calls.append((req.method, req.url.path))
        p = req.url.path
        if p.startswith(f"/orgs/{ORG}/members/"):
            return httpx.Response(204 if p.rsplit("/", 1)[1].lower() in self.members else 404, json={})
        if p.startswith("/user/") and p.rsplit("/", 1)[1] in self.ids:
            return httpx.Response(200, json={"login": self.ids[p.rsplit("/", 1)[1]]})
        return httpx.Response(200, json={"ok": 1})


async def _call(monkeypatch, rec, name, args):
    class _C(_REAL):
        def __init__(self, *a, **kw):
            kw.pop("transport", None)
            super().__init__(*a, transport=httpx.MockTransport(rec), **kw)

    monkeypatch.setattr(httpx, "AsyncClient", _C)
    s = Settings(auth_mode="env", github_token="t", github_org=ORG, mcp_transport="stdio")
    mcp = create_mcp_server(s, check_grant=lambda n: True)
    res = await mcp.call_tool(name, args)
    out = res[0] if isinstance(res, tuple) else res
    return out[0].text if isinstance(out, list) else str(out)


@pytest.mark.asyncio
@pytest.mark.parametrize("name,args", [
    ("github_billing_get_budget_org", {"org": "rival-co", "budget_id": "b"}),                       # /organizations/{org}/...
    ("github_actions_get_actions_cache_retention_limit_for_org_c7d0ba", {"org": "rival-co"}),
    ("github_agent_tasks_list_tasks_for_repo", {"owner": "rival-co", "repo": "r"}),                       # /agents/repos/{owner}/...
    ("github_orgs_update_membership_for_authenticated_user", {"org": "rival-co", "body": {"state": "active"}, "confirm": True}),  # /user/memberships/orgs/{org}
    ("github_activity_list_public_events_for_repo_network", {"owner": "rival-co", "repo": "r"}),     # /networks/{owner}/...
    ("github_users_get_by_username", {"username": "stranger"}),                                      # /users/{username}
    ("github_users_block", {"username": "stranger", "confirm": True}),                               # /user/blocks/{username} (write)
])
async def test_path_families_refused_for_foreign_target(monkeypatch, name, args):
    import github_org_mcp.tools.generated_ops as G
    assert name in {o["name"] for o in G.OPS}
    rec = _Rec()
    out = await _call(monkeypatch, rec, name, args)
    assert "unauthorized" in out
    assert not [c for c in rec.calls if not c[1].startswith(f"/orgs/{ORG}/members/")]  # at most the membership probe, never the operation


@pytest.mark.asyncio
async def test_every_family_has_a_refusal_case_by_template():
    """Resolve each family by path template so renamed tools cannot silently skip the check."""
    import github_org_mcp.tools.generated_ops as G
    fams = {"/organizations/{org}/settings/billing/budgets": "GET", "/agents/repos/{owner}/{repo}/tasks": "GET",
            "/user/memberships/orgs/{org}": "PATCH", "/networks/{owner}/{repo}/events": "GET",
            "/users/{username}": "GET", "/user/blocks/{username}": "PUT", "/users/{username}/projectsV2/{project_number}/items": "POST",
            "/users/{user_id}/projectsV2/{project_number}/views": "POST", "/user/{account_id}": "GET"}
    from github_org_mcp.generated_client import GeneratedClient, guard
    c = GeneratedClient("t", ORG)
    for path, m in fams.items():
        op = next(o for o in G.OPS if o["path"] == path and o["method"] == m)
        kw = {p["py"]: ("rival-co" if p["wire"] in ("org", "owner", "username") else "7") for p in op["params"] if p["loc"] == "path"}
        c._members, c.login_of_id = {"rival-co": False}, (lambda v: _aret("rival-co"))
        assert "unauthorized" in (await guard(op, kw, c)), path


async def _aret(v):
    return v


@pytest.mark.asyncio
async def test_member_and_self_are_allowed(monkeypatch):
    rec = _Rec(members=["Alice-Dev"], ids={"42": "alice-dev"})
    out = await _call(monkeypatch, rec, "github_users_get_by_username", {"username": "alice-dev"})
    assert "unauthorized" not in out and ("GET", "/users/alice-dev") in rec.calls
    rec2 = _Rec()
    out = await _call(monkeypatch, rec2, "github_users_get_by_username", {"username": ORG.upper()})
    assert "unauthorized" not in out and ("GET", f"/users/{ORG.upper()}") in rec2.calls
    rec3 = _Rec()
    out = await _call(monkeypatch, rec3, "github_repos_get", {"owner": ORG, "repo": "r"})
    assert "unauthorized" not in out


@pytest.mark.asyncio
async def test_user_id_resolved_to_login_before_membership(monkeypatch):
    import github_org_mcp.tools.generated_ops as G
    op = next(o for o in G.OPS if o["path"] == "/users/{user_id}/projectsV2/{project_number}/views")
    rec = _Rec(members=["alice-dev"], ids={"42": "alice-dev", "43": "outsider"})
    args = {"user_id": "42", "project_number": 1, "body": {"name": "v", "layout": "table"}, "confirm": True}
    out = await _call(monkeypatch, rec, op["name"], args)
    assert "unauthorized" not in out
    rec = _Rec(members=["alice-dev"], ids={"43": "outsider"})
    out = await _call(monkeypatch, rec, op["name"], {**args, "user_id": "43"})
    assert "unauthorized" in out and not any(c[1].endswith("/views") for c in rec.calls)


@pytest.mark.asyncio
async def test_job_logs_302_followed_without_token(monkeypatch):
    seen = []

    def h(req):
        seen.append(req)
        if req.url.host == "api.github.com":
            return httpx.Response(302, headers={"Location": "https://blob.example.test/logs?sig=1"})
        return httpx.Response(200, text="step 1 ok\nstep 2 ok", headers={"content-type": "text/plain"})

    c, C = _client(h)
    monkeypatch.setattr(httpx, "AsyncClient", C)
    c.org = ORG
    out = await c.request("GET", f"/repos/{ORG}/r/actions/jobs/9/logs")
    assert out == {"text": "step 1 ok\nstep 2 ok"}
    assert "authorization" not in seen[1].headers and seen[1].url.host == "blob.example.test"


@pytest.mark.asyncio
async def test_redirect_to_non_https_refused_and_zip_logs_not_followed(monkeypatch):
    c, C = _client(lambda req: httpx.Response(302, headers={"Location": "http://evil.test/x"}))
    monkeypatch.setattr(httpx, "AsyncClient", C)
    c.org = ORG
    with pytest.raises(GitHubError):
        await c.request("GET", f"/repos/{ORG}/r/dependency-graph/sbom/fetch-report/abc")
    import github_org_mcp.tools.generated_ops as G
    assert not any("download-workflow-run-logs" in o["name"] for o in G.OPS)
