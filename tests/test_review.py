"""Review rules for the generated tools: withheld fields, paging, write-once, descriptions, no confirm parameter."""
import asyncio
import json

import httpx
import pytest
from mcp.server.fastmcp import FastMCP

from github_org_mcp.generated_client import GeneratedClient, guard
from github_org_mcp.tools import generated as G
from github_org_mcp.tools import generated_ops as OPSMOD

ORG = "acme"
BY = {o["name"]: o for o in G.OPS}
ALL = ("read", "restricted_read", "write", "high_risk")
_REAL = httpx.AsyncClient


def _op(method, path):
    return next(o for o in G.OPS if o["method"] == method and o["path"] == path)


def _app():
    mcp = FastMCP("t")
    G.register(mcp, lambda: GeneratedClient("tok", ORG, "https://api.github.com"), check_grant=lambda n: True,
               guard=guard, served=ALL)
    return mcp


async def _run(monkeypatch, handler, op, args):
    seen = []

    def h(req):
        seen.append(req)
        return handler(req)

    class _C(_REAL):
        def __init__(self, *a, **kw):
            kw.pop("transport", None)
            super().__init__(*a, transport=httpx.MockTransport(h), **kw)

    async def nosleep(_):
        return None

    monkeypatch.setattr(httpx, "AsyncClient", _C)
    monkeypatch.setattr(asyncio, "sleep", nosleep)
    res = await _app().call_tool(op["name"], args)
    out = res[0] if isinstance(res, tuple) else res
    return (out[0].text if isinstance(out, list) else str(out)), seen


def _err(text):
    return json.loads(text)["error"]


def test_withheld_keys():
    d = G.slim({"login": "a", "description": "d", "email": "x@y.z", "emails_url": "u", "api_key": "k", "apiKey": "k",
                "api-key": "k", "Secret Value": "s", "client_secret": "c", "tokenExpiresAt": "t", "private_key_id": "1",
                "cost_per_minute": 1, "customFields": [1], "request_body": "b", "log": "l", "run_log": "l", "payload": "p",
                "secret_scanning": {"status": "enabled"}, "has_token": True, "blog": "b", "commands_url": "c"})
    assert set(d) == {"login", "description", "secret_scanning", "has_token", "blog"}
    d = G.slim([{"name": "API Key", "value": "v"}, {"name": "color", "value": "red"}])
    assert d == [{"name": "API Key"}, {"name": "color", "value": "red"}]


def test_every_class_is_served_marked_untested_and_off_by_default():
    mcp = FastMCP("t")
    G.register(mcp, lambda: None, check_grant=lambda n: True, guard=guard)
    import asyncio as a
    tools = a.run(mcp.list_tools())
    assert tools and len(tools) == len(G.OPS)
    assert {o["cls"] for o in G.OPS} == set(ALL)
    none = FastMCP("t")
    G.register(none, lambda: None, guard=guard)
    assert not a.run(none.list_tools())
    assert all("[not yet tested with a live account]" in t.description for t in tools)
    assert all(t.meta["requiresExplicitGrant"] is True for t in tools)


def test_held_back_reads():
    for method, path in (("GET", "/repos/{owner}/{repo}/contents/{path}"), ("GET", "/search/users"),
                         ("GET", "/repos/{owner}/{repo}/git/blobs/{file_sha}")):
        assert _op(method, path)["cls"] == "restricted_read"


def test_no_confirm_parameter_and_write_descriptions():
    import asyncio as a
    tools = {t.name: t for t in a.run(_app().list_tools())}
    for name, op in BY.items():
        assert "confirm" not in tools[name].inputSchema.get("properties", {})
        if op["cls"] in ("write", "high_risk"):
            assert "needs confirm" not in tools[name].description


def test_per_page_documented_and_capped():
    p = next(p for p in _op("GET", "/repos/{owner}/{repo}/branches")["params"] if p["wire"] == "per_page")
    assert "50" in p["desc"]


@pytest.mark.asyncio
async def test_per_page_capped_and_next_page_named(monkeypatch):
    op = _op("GET", "/repos/{owner}/{repo}/branches")

    def h(req):
        return httpx.Response(200, json=[{"name": "main"}], headers={"Link": '<https://api.github.com/x?per_page=50&page=2>; rel="next"'})

    out, seen = await _run(monkeypatch, h, op, {"owner": ORG, "repo": "r", "per_page": 100})
    assert seen[0].url.params["per_page"] == "50"
    d = json.loads(out)
    assert d["items"] == [{"name": "main"}] and "page=2" in d["_more"]


@pytest.mark.asyncio
async def test_cursor_paging_hint(monkeypatch):
    op = _op("GET", "/orgs/{org}/projectsV2")
    h = lambda req: httpx.Response(200, json=[{"id": 1}], headers={"Link": '<https://api.github.com/x?after=abc123&per_page=50>; rel="next"'})  # noqa: E731
    out, _ = await _run(monkeypatch, h, op, {"org": ORG})
    assert "after=abc123" in json.loads(out)["_more"]


@pytest.mark.asyncio
async def test_oversize_answer_says_how_to_narrow(monkeypatch):
    op = _op("GET", "/repos/{owner}/{repo}/branches")
    out, _ = await _run(monkeypatch, lambda r: httpx.Response(200, json=[{"name": "n" * 590, "i": i} for i in range(49)]), op,
                        {"owner": ORG, "repo": "r"})
    assert "per_page" in json.loads(out)["note"]


@pytest.mark.asyncio
async def test_commit_author_email_filter_refused(monkeypatch):
    op = _op("GET", "/repos/{owner}/{repo}/commits")
    out, seen = await _run(monkeypatch, lambda r: httpx.Response(200, json=[]), op, {"owner": ORG, "repo": "r", "author": "a@b.co"})
    assert _err(out)["code"] == "invalid_argument" and not seen


WRITE = _op("POST", "/repos/{owner}/{repo}/issues")
ARGS = {"owner": ORG, "repo": "r", "body": {"title": "t"}}


@pytest.mark.asyncio
@pytest.mark.parametrize("resp", [httpx.Response(500, json={"message": "boom"}), httpx.Response(502, text="bad gateway"),
                                  httpx.Response(302, headers={"Location": "https://api.github.com/other"}),
                                  httpx.Response(201, content=b""), httpx.Response(200, content=b"")])
async def test_unclear_write_is_sent_once_and_says_maybe_executed(monkeypatch, resp):
    out, seen = await _run(monkeypatch, lambda r: resp, WRITE, ARGS)
    e = _err(out)
    assert len(seen) == 1
    assert e["retryable"] is False and e["code"] == "outcome_unknown" and "may have been executed" in e["message"]


@pytest.mark.asyncio
async def test_write_timeout_sent_once(monkeypatch):
    def h(r):
        raise httpx.ReadTimeout("slow")

    out, seen = await _run(monkeypatch, h, WRITE, ARGS)
    e = _err(out)
    assert len(seen) == 1 and e["retryable"] is False and "may have been executed" in e["message"]


@pytest.mark.asyncio
async def test_write_429_not_executed_and_retryable(monkeypatch):
    out, seen = await _run(monkeypatch, lambda r: httpx.Response(429, json={"message": "slow down"}), WRITE, ARGS)
    e = _err(out)
    assert e["retryable"] is True and e["code"] == "rate_limited" and "Not executed" in e["message"] and e["http_status"] == 429


@pytest.mark.asyncio
async def test_write_4xx_shows_vendor_reason(monkeypatch):
    body = {"message": "Validation Failed", "errors": [{"resource": "Issue", "field": "title", "code": "missing_field"}]}
    out, seen = await _run(monkeypatch, lambda r: httpx.Response(422, json=body), WRITE, ARGS)
    e = _err(out)
    assert len(seen) == 1 and "Validation Failed" in e["message"] and "title" in e["message"] and e["retryable"] is False


@pytest.mark.asyncio
async def test_delete_204_is_success_and_post_with_body_returned(monkeypatch):
    op = _op("DELETE", "/repos/{owner}/{repo}/labels/{name}")
    out, _ = await _run(monkeypatch, lambda r: httpx.Response(204), op, {"owner": ORG, "repo": "r", "name": "bug"})
    assert json.loads(out) == {"ok": True}
    out, _ = await _run(monkeypatch, lambda r: httpx.Response(201, json={"number": 5, "email": "x@y.z"}), WRITE, ARGS)
    assert json.loads(out) == {"number": 5}


@pytest.mark.asyncio
async def test_read_still_retries_server_errors(monkeypatch):
    op = _op("GET", "/repos/{owner}/{repo}/branches")
    n = {"i": 0}

    def h(r):
        n["i"] += 1
        return httpx.Response(500 if n["i"] < 3 else 200, json=[{"name": "m"}])

    out, seen = await _run(monkeypatch, h, op, {"owner": ORG, "repo": "r"})
    assert len(seen) == 3 and json.loads(out)[0]["name"] == "m"


def test_class_counts_fixed():
    c = {}
    for o in G.OPS:
        c[o["cls"]] = c.get(o["cls"], 0) + 1
    assert c["read"] + c["restricted_read"] + c["write"] + c["high_risk"] == len(G.OPS)
    assert OPSMOD.UNTESTED is True


SECRET_ARGS = {
    "github_actions_create_registration_token_for_org": {"org": ORG},
    "github_actions_create_remove_token_for_repo": {"owner": ORG, "repo": "r"},
    "github_actions_generate_runner_jitconfig_for_org": {"org": ORG, "body": {"name": "n", "runner_group_id": 1, "labels": ["a"]}},
}


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(SECRET_ARGS))
async def test_runner_token_tools_return_the_token_whole(monkeypatch, name):
    long_token = "A" * 2000
    body = {"token": long_token, "expires_at": "2026-01-01T00:00:00Z", "encoded_jit_config": long_token, "runner": {"id": 1}}
    out, seen = await _run(monkeypatch, lambda r: httpx.Response(201, json=body), BY[name], SECRET_ARGS[name])
    data = json.loads(out)
    assert len(seen) == 1 and data.get("token", data.get("encoded_jit_config")) == long_token
    assert BY[name]["cls"] == "high_risk" and name in G.SECRET_TOOLS
    desc = {t.name: t.description for t in await _app().list_tools()}[name]
    assert desc.startswith("Returns a password / secret in plain text")


@pytest.mark.asyncio
async def test_secret_scanning_alert_tools_return_the_secret_and_nothing_else_does(monkeypatch):
    alert = {"number": 1, "secret": "ghp_leaked_value", "secret_type": "github_personal_access_token"}
    op = BY["github_secret_scanning_get_alert"]
    out, _ = await _run(monkeypatch, lambda r: httpx.Response(200, json=alert), op, {"owner": ORG, "repo": "r", "alert_number": 1})
    assert json.loads(out)["secret"] == "ghp_leaked_value"
    assert op["name"] in G.SECRET_TOOLS and op["cls"] == "restricted_read"
    other = _op("GET", "/repos/{owner}/{repo}/actions/secrets/{secret_name}")
    out, _ = await _run(monkeypatch, lambda r: httpx.Response(200, json={"name": "X", "api_key": "plain", "token": "t"}), other,
                        {"owner": ORG, "repo": "r", "secret_name": "X"})
    assert "plain" not in out and '"t"' not in out
    assert not (set(G.SECRET_TOOLS) - {o["name"] for o in G.OPS})


@pytest.mark.asyncio
async def test_secret_tool_answer_is_not_logged_or_put_in_errors(monkeypatch, caplog):
    name = "github_actions_create_registration_token_for_org"
    out, _ = await _run(monkeypatch, lambda r: httpx.Response(403, json={"message": "Must have admin rights"}), BY[name], SECRET_ARGS[name])
    assert "Must have admin rights" in _err(out)["message"] and "token" not in out.lower().replace("registration", "")
    assert "ghs_" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("resp", [httpx.Response(200, text="<html>ok</html>", headers={"content-type": "text/html"}),
                                  httpx.Response(200, content=b"not json")])
async def test_write_with_a_non_json_answer_is_unknown(monkeypatch, resp):
    out, seen = await _run(monkeypatch, lambda r: resp, WRITE, ARGS)
    e = _err(out)
    assert len(seen) == 1 and e["retryable"] is False and "may have been executed" in e["message"]


@pytest.mark.asyncio
async def test_write_429_is_sent_once(monkeypatch):
    _, seen = await _run(monkeypatch, lambda r: httpx.Response(429, headers={"Retry-After": "1"}, json={"message": "x"}), WRITE, ARGS)
    assert len(seen) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("resp,retryable", [(httpx.Response(502, text="x"), False), (httpx.Response(302, headers={"Location": "/x"}), False),
                                            (httpx.Response(200, content=b""), False), (httpx.Response(200, text="nope"), False),
                                            (httpx.Response(429, json={}), True)])
async def test_hand_written_write_tools_report_unknown_outcome(monkeypatch, resp, retryable):
    from github_org_mcp.api_client import GitHubClient
    from github_org_mcp.tools import members

    calls = []

    def h(req):
        calls.append(req)
        return resp

    class _C(_REAL):
        def __init__(self, *a, **kw):
            kw.pop("transport", None)
            super().__init__(*a, transport=httpx.MockTransport(h), **kw)

    monkeypatch.setattr(httpx, "AsyncClient", _C)
    mcp = FastMCP("t")
    members.register(mcp, lambda: GitHubClient("tok", ORG))
    for name, args in (("github_set_org_membership", {"username": "u"}), ("github_remove_org_member", {"username": "u"}),
                       ("github_create_org_invitation", {"email": "a@b.c"}), ("github_cancel_org_invitation", {"invitation_id": 3})):
        calls.clear()
        res = await mcp.call_tool(name, args)
        out = res[0] if isinstance(res, tuple) else res
        text = out[0].text if isinstance(out, list) else str(out)
        e = _err(text)
        assert len(calls) == 1 and e["retryable"] is retryable
        assert ("Not executed" in e["message"]) if retryable else ("may have been executed" in e["message"])


@pytest.mark.asyncio
@pytest.mark.parametrize("q,ok", [("x org:acme", True), ("x repo:acme/r", True), ("x", False), ("x org:other", False),
                                  ("author-email:a@b.co org:acme", False), ("a@b.co in:email org:acme", False), ("x org:acme org:other", False)])
async def test_search_is_bound_and_takes_no_email(monkeypatch, q, ok):
    op = _op("GET", "/search/commits")
    out, seen = await _run(monkeypatch, lambda r: httpx.Response(200, json={"items": []}), op, {"q": q})
    assert bool(seen) is ok


@pytest.mark.asyncio
async def test_email_in_text_and_amounts_are_withheld(monkeypatch):
    op = _op("GET", "/repos/{owner}/{repo}/commits/{ref}")
    body = {"sha": "1", "commit": {"message": "fix\n\nCo-authored-by: Bob <bob@private.com>"}}
    out, _ = await _run(monkeypatch, lambda r: httpx.Response(200, json=body), op, {"owner": ORG, "repo": "r", "ref": "main"})
    assert "private.com" not in out
    d = G.slim({"grossAmount": 1, "netAmount": 2, "consumed_amount": 3, "issue_field_values": [1], "product": "x"})
    assert d == {"product": "x"}


def test_post_that_deletes_says_so():
    assert "deletes or removes" in OPSMOD.EFFECTS["github_orgs_delete_attestations_bulk"]
