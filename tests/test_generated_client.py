"""Guard / client behaviour of the generated GitHub tools: org binding, retries, redaction, default-off registration."""
import httpx
import pytest

from github_org_mcp.api_client import GitHubError
from github_org_mcp.config import Settings
from github_org_mcp.generated_client import GeneratedClient, redact
from github_org_mcp.server import create_mcp_server
from github_org_mcp.tools import generated


@pytest.fixture(autouse=True)
def _serve_every_class(monkeypatch):
    """Production serves only plain reads (generated.SERVED); these tests still cover every class."""
    monkeypatch.setitem(generated.register.__kwdefaults__, "served", ("read", "restricted_read", "write", "high_risk"))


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
            return httpx.Response(302, headers={"Location": "https://acct.blob.core.windows.net/logs?sig=1"})
        return httpx.Response(200, text="step 1 ok\nstep 2 ok", headers={"content-type": "text/plain"})

    c, C = _client(h)
    monkeypatch.setattr(httpx, "AsyncClient", C)
    c.org = ORG
    out = await c.request("GET", f"/repos/{ORG}/r/actions/jobs/9/logs")
    assert out == {"text": "step 1 ok\nstep 2 ok"}
    assert "authorization" not in seen[1].headers and seen[1].url.host == "acct.blob.core.windows.net"


@pytest.mark.asyncio
async def test_redirect_to_non_https_refused_and_zip_logs_not_followed(monkeypatch):
    c, C = _client(lambda req: httpx.Response(302, headers={"Location": "http://objects.githubusercontent.com/x"}))
    monkeypatch.setattr(httpx, "AsyncClient", C)
    c.org = ORG
    with pytest.raises(GitHubError):
        await c.request("GET", f"/repos/{ORG}/r/dependency-graph/sbom/fetch-report/abc")
    import github_org_mcp.tools.generated_ops as G
    assert not any("download-workflow-run-logs" in o["name"] for o in G.OPS)


# ---- body targets, unbindable ops, redirect hardening ----------------------------------------
def _op(path, method):
    import github_org_mcp.tools.generated_ops as G
    return next(o for o in G.OPS if o["path"] == path and o["method"] == method)


@pytest.mark.asyncio
@pytest.mark.parametrize("path,method,extra,body", [
    ("/repos/{owner}/{repo}/transfer", "POST", {"owner": ORG, "repo": "r"}, {"new_owner": "rival-co"}),
    ("/repos/{owner}/{repo}/forks", "POST", {"owner": ORG, "repo": "r"}, {"organization": "rival-co"}),
    ("/repos/{template_owner}/{template_repo}/generate", "POST", {"template_owner": ORG, "template_repo": "t"}, {"owner": "Rival-Co", "name": "n"}),
    ("/repos/{template_owner}/{template_repo}/generate", "POST", {"template_owner": "rival-co", "template_repo": "t"}, {"name": "n"}),
    ("/repos/{owner}/{repo}/code-scanning/codeql/variant-analyses", "POST", {"owner": ORG, "repo": "r"}, {"repository_owners": [ORG, "rival-co"], "language": "python", "query_pack": "q"}),
])
async def test_body_and_template_targets_refused(monkeypatch, path, method, extra, body):
    op = _op(path, method)
    rec = _Rec()
    out = await _call(monkeypatch, rec, op["name"], {**extra, "body": body, "confirm": True})
    assert "unauthorized" in out and rec.calls == []


@pytest.mark.asyncio
async def test_body_target_equal_to_org_allowed_and_absent_allowed(monkeypatch):
    op = _op("/repos/{owner}/{repo}/forks", "POST")
    for body in ({"organization": ORG.upper()}, {}):
        rec = _Rec()
        out = await _call(monkeypatch, rec, op["name"], {"owner": ORG, "repo": "r", "body": body, "confirm": True})
        assert "unauthorized" not in out and ("POST", f"/repos/{ORG}/r/forks") in rec.calls


@pytest.mark.asyncio
async def test_org_scoped_username_needs_no_membership(monkeypatch):
    """Adding a non-member to the bound org (PUT /orgs/{org}/memberships/{username}) must not need a membership probe."""
    op = _op("/orgs/{org}/memberships/{username}", "PUT")
    rec = _Rec()
    out = await _call(monkeypatch, rec, op["name"], {"org": ORG, "username": "newhire", "confirm": True, "body": {"role": "member"}})
    assert "unauthorized" not in out and rec.calls == [("PUT", f"/orgs/{ORG}/memberships/newhire")]


@pytest.mark.parametrize("path,method", [
    ("/user/installations/{installation_id}/repositories/{repository_id}", "PUT"),
    ("/user/installations/{installation_id}/repositories/{repository_id}", "DELETE"),
    ("/app/installations/{installation_id}", "DELETE"), ("/app/installations/{installation_id}/suspended", "PUT"),
    ("/app/installations/{installation_id}/suspended", "DELETE"), ("/app/hook/config", "PATCH"),
    ("/credentials/revoke", "POST"), ("/applications/{client_id}/grant", "DELETE"), ("/applications/{client_id}/token", "DELETE")])
@pytest.mark.asyncio
async def test_unbindable_ops_refused_by_client_and_not_generated(monkeypatch, path, method):
    import github_org_mcp.tools.generated_ops as G
    assert not any(o["path"] == path and o["method"] == method for o in G.OPS)  # excluded in the ledger
    c, C = _client(lambda req: pytest.fail("request must not be sent"))
    monkeypatch.setattr(httpx, "AsyncClient", C)
    concrete = path.replace("{installation_id}", "5").replace("{repository_id}", "6").replace("{client_id}", "Iv1.abc")
    with pytest.raises(GitHubError) as e:
        await c.request(method, concrete)
    assert e.value.status_code == 403


@pytest.mark.parametrize("url,ok", [
    ("https://productionresultssa1.blob.core.windows.net/x?sig=1", True), ("https://objects.githubusercontent.com/a", True),
    ("https://pipelines.actions.githubusercontent.com/a", True), ("https://api.github.com/x", True),
    ("http://objects.githubusercontent.com/a", False), ("https://evil.test/a", False), ("https://githubusercontent.com.evil.test/a", False),
    ("https://user:pw@objects.githubusercontent.com/a", False), ("https://objects.githubusercontent.com:8443/a", False),
    ("https://objects.githubusercontent.com:443/a", True), ("https://127.0.0.1/a", False), ("https://notgithub.com/a", False)])
def test_download_host_allow_list(url, ok):
    assert GeneratedClient._download_url_ok(url) is ok


@pytest.mark.asyncio
async def test_download_streamed_with_byte_cap(monkeypatch):
    import github_org_mcp.generated_client as M
    monkeypatch.setattr(M, "MAX_DOWNLOAD", 1000)

    def h(req):
        if req.url.host == "api.github.com":
            return httpx.Response(302, headers={"Location": "https://objects.githubusercontent.com/big"})
        return httpx.Response(200, content=b"x" * 50000, headers={"content-type": "text/plain"})

    c, C = _client(h)
    monkeypatch.setattr(httpx, "AsyncClient", C)
    c.org = ORG
    out = await c.request("GET", f"/repos/{ORG}/r/actions/jobs/9/logs")
    assert out["truncated"] is True and len(out["text"]) == 1000


@pytest.mark.asyncio
@pytest.mark.parametrize("path", [f"/orgs/{ORG}/members/someone", f"/repos/{ORG}/r/zipball/main", f"/repos/{ORG}/r/actions/runs/1/logs"])
async def test_unfollowed_redirect_is_an_explicit_error(monkeypatch, path):
    c, C = _client(lambda req: httpx.Response(302, headers={"Location": "https://objects.githubusercontent.com/z"}))
    monkeypatch.setattr(httpx, "AsyncClient", C)
    c.org = ORG
    with pytest.raises(GitHubError) as e:
        await c.request("GET", path)
    assert e.value.status_code == 302


# ---- qualified names, key normalisation, nesting ------------------------------------------------
from github_org_mcp.generated_client import _body_violation  # noqa: E402


@pytest.mark.parametrize("body", [
    {"repositories": ["rival-co/secret"]}, {"repositories": [f"{ORG}/ok", "Rival-Co/x"]},
    {"repository_lists": ["rival-co/list"]}, {"repositoryLists": ["rival-co/list"]},
    {"New_Owner": "rival-co"}, {"OWNER": "rival-co"}, {"newOwner": "rival-co"}, {"repositoryOwners": ["rival-co"]},
    {"repository-owners": [ORG, "rival-co"]}, {"Organization": "rival-co"},
    {"a": {"b": [{"owner": "rival-co"}]}}, [{"repositories": ["rival-co/x"]}], {"outer": {"headRepo": "rival-co/fork"}},
    {"github_repository": "rival-co/app"},
])
def test_body_violations_detected(body):
    assert _body_violation(body, ORG) is not None


@pytest.mark.parametrize("body", [
    {"repositories": [f"{ORG}/a", f"{ORG.upper()}/b", "bare-name"]}, {"New_Owner": ORG.upper()}, {"ref": "refs/heads/feature/x"},
    {"head": "feature/x", "title": "t"}, {"nested": [{"owner": ORG}]}, {},
])
def test_body_clean_values_pass(body):
    assert _body_violation(body, ORG) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("path,method,extra,body", [
    ("/repos/{owner}/{repo}/code-scanning/codeql/variant-analyses", "POST", {"owner": ORG, "repo": "r"},
     {"repositories": ["rival-co/secret"], "language": "python", "query_pack": "q"}),
    ("/repos/{owner}/{repo}/code-scanning/codeql/variant-analyses", "POST", {"owner": ORG, "repo": "r"},
     {"repository_lists": ["rival-co/l"], "language": "python", "query_pack": "q"}),
    ("/user/migrations", "POST", {}, {"repositories": ["rival-co/x"]}),
    ("/orgs/{org}/migrations", "POST", {"org": ORG}, {"repositories": [f"{ORG}/ok", "rival-co/x"]}),
    ("/repos/{owner}/{repo}/transfer", "POST", {"owner": ORG, "repo": "r"}, {"newOwner": "rival-co"}),
])
async def test_qualified_names_refused_end_to_end(monkeypatch, path, method, extra, body):
    op = _op(path, method)
    rec = _Rec()
    out = await _call(monkeypatch, rec, op["name"], {**extra, "body": body, "confirm": True})
    assert "unauthorized" in out and rec.calls == []


def test_repo_names_and_exempt_registry_repository():
    assert _body_violation({"name": "t", "repo_names": ["rival-co/x"]}, ORG) is not None
    assert _body_violation({"name": "t", "repoNames": [f"{ORG}/x"]}, ORG) is None
    assert _body_violation({"repository": "feature/x"}, ORG) is not None  # generic: owner/repo form
    assert _body_violation({"repository": "feature/x"}, ORG, {"repository"}) is None


@pytest.mark.asyncio
async def test_storage_record_repository_plain_name_allowed_teams_repo_names_refused(monkeypatch):
    op = _op("/orgs/{org}/artifacts/metadata/storage-record", "POST")
    rec = _Rec()
    body = {"name": "img", "digest": "sha256:" + "a" * 64, "registry_url": "https://r.example.test", "repository": "feature/x"}
    out = await _call(monkeypatch, rec, op["name"], {"org": ORG, "body": body, "confirm": True})
    assert "unauthorized" not in out and rec.calls == [("POST", f"/orgs/{ORG}/artifacts/metadata/storage-record")]
    top = _op("/orgs/{org}/teams", "POST")
    rec = _Rec()
    out = await _call(monkeypatch, rec, top["name"], {"org": ORG, "body": {"name": "t", "repo_names": ["rival-co/x"]}, "confirm": True})
    assert "unauthorized" in out and rec.calls == []


@pytest.mark.asyncio
async def test_pull_head_from_foreign_fork_into_bound_repo_allowed(monkeypatch):
    """`head: rival-co:branch` only pulls from a foreign fork INTO the bound repo (path owner is bound); not a foreign write."""
    op = _op("/repos/{owner}/{repo}/pulls", "POST")
    rec = _Rec()
    out = await _call(monkeypatch, rec, op["name"], {"owner": ORG, "repo": "r", "body": {"head": "rival-co:feature", "base": "main", "title": "t"}, "confirm": True})
    assert "unauthorized" not in out and rec.calls == [("POST", f"/repos/{ORG}/r/pulls")]


# ---- QA return: public keys, label/topic search, 202/204 write outcomes ----
def test_redact_still_blanks_key_without_reveal():
    assert redact({"key_id": "1", "key": "abc"})["key"] == "[redacted]"


@pytest.mark.asyncio
@pytest.mark.parametrize("name,args", [
    ("github_actions_get_org_public_key", {"org": ORG}),
    ("github_dependabot_get_repo_public_key", {"owner": ORG, "repo": "r"}),
    ("github_actions_get_environment_public_key", {"owner": ORG, "repo": "r", "environment_name": "prod"}),
    ("github_codespaces_get_public_key_for_authenticated_user", {}),
    ("github_private_registries_get_org_public_key", {"org": ORG}),
])
async def test_public_key_answers_keep_key(monkeypatch, name, args):
    def h(req):
        return httpx.Response(200, json={"key_id": "568250167242549743", "key": "Zm9vYmFyLXB1YmxpYy1rZXk="})
    out = await _call(monkeypatch, h, name, args)
    assert "Zm9vYmFyLXB1YmxpYy1rZXk=" in out and "redacted" not in out and "withheld" not in out


@pytest.mark.asyncio
async def test_search_topics_needs_no_qualifier_and_labels_check_repo_owner(monkeypatch):
    seen = []

    def h(req):
        seen.append(req.url.path)
        if req.url.path.startswith("/repositories/"):
            return httpx.Response(200, json={"owner": {"login": ORG if req.url.path.endswith("/7") else "rival-co"}})
        return httpx.Response(200, json={"total_count": 0, "items": []})
    out = await _call(monkeypatch, h, "github_search_topics", {"q": "python"})
    assert "unauthorized" not in out and "/search/topics" in seen
    out = await _call(monkeypatch, h, "github_search_labels", {"repository_id": 7, "q": "bug"})
    assert "unauthorized" not in out and "/search/labels" in seen
    seen.clear()
    out = await _call(monkeypatch, h, "github_search_labels", {"repository_id": 8, "q": "bug"})
    assert "unauthorized" in out and "/search/labels" not in seen
    out = await _call(monkeypatch, h, "github_search_topics", {"q": "a@b.com"})
    assert "e-mail" in out


@pytest.mark.asyncio
@pytest.mark.parametrize("status,body,ok", [(204, None, True), (202, None, False), (200, None, False), (201, None, False), (202, {"id": 1}, True)])
async def test_write_empty_2xx_is_unknown_only_204_succeeds(monkeypatch, status, body, ok):
    def h(req):
        return httpx.Response(status, json=body) if body is not None else httpx.Response(status)
    out = await _call(monkeypatch, h, "github_users_block", {"username": ORG})
    if ok:
        assert "outcome_unknown" not in out and "check" not in out.lower().split("ok")[0]
    else:
        assert "outcome_unknown" in out or "may" in out
