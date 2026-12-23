# Copyright 2026 MSPbots.ai
# SPDX-License-Identifier: Apache-2.0
"""Tools shipped switched off, over HTTP as a gateway or the Context Engine calls this server."""
import json

import httpx
import pytest
from starlette.testclient import TestClient

from github_org_mcp import __main__ as entry
from github_org_mcp.config import Settings
from github_org_mcp.server import create_mcp_server
from github_org_mcp.tools import explicit
from github_org_mcp.tools.generated_ops import OPS

OPEN = {explicit.HEADER: "1"}
CREDS = {"X-GitHub-Token": "gho_test", "X-GitHub-Org": "acme"}
ALL = {op["name"] for op in OPS}
PROBE = "github_meta_get"


@pytest.fixture
def rpc(monkeypatch):
    sent = []

    async def send(client, request, **kw):
        sent.append(request)
        return httpx.Response(200, json={"verifiable_password_authentication": True}, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    settings = Settings(auth_mode="gateway")
    app = entry._build_http_app(create_mcp_server(settings, check_grant=explicit.opened), settings)
    with TestClient(app) as client:

        def call(method, params=None, headers=None):
            r = client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
                headers={"Accept": "application/json, text/event-stream", **CREDS, **(headers or {})},
            )
            assert r.status_code == 200, r.text
            body = r.text
            if body.lstrip().startswith(("event:", "data:")):
                body = next(ln for ln in body.splitlines() if ln.startswith("data:"))[5:].strip()
            return json.loads(body)["result"]

        call.sent = sent
        yield call


def tools(result):
    return {t["name"]: t for t in result["tools"]}


@pytest.mark.asyncio
async def test_listed_only_with_the_header(rpc):
    before = tools(rpc("tools/list"))
    after = tools(rpc("tools/list", headers=OPEN))
    new = set(after) - set(before)
    assert new == ALL and new
    assert all(after[n]["_meta"][explicit.MARK] is True for n in new)
    assert {n: after[n] for n in before} == before
    plain = {t.name for t in await create_mcp_server(Settings(auth_mode="gateway")).list_tools()}  # as built without any grant
    assert set(before) == plain
    assert set(tools(rpc("tools/list"))) == set(before)


def test_a_generated_tool_is_refused_without_the_header(rpc):
    call = {"name": PROBE, "arguments": {}}
    refused = rpc("tools/call", call)
    assert refused["isError"] and "Unknown tool" in refused["content"][0]["text"]
    assert not rpc.sent
    assert not rpc("tools/call", call, OPEN).get("isError")
    assert len(rpc.sent) == 1 and rpc.sent[0].url.path == "/meta"


@pytest.mark.parametrize("cls", ["write", "high_risk", "restricted_read"])
def test_the_header_is_needed_for_every_class(rpc, cls):
    names = [op["name"] for op in OPS if op["cls"] == cls]
    assert names
    for name in names[:100]:  # no header: not listed, refused like an unknown tool, nothing sent
        refused = rpc("tools/call", {"name": name, "arguments": {}})
        assert refused["isError"] and "Unknown tool" in refused["content"][0]["text"]
    assert not rpc.sent
    assert not set(names) & set(tools(rpc("tools/list")))
    assert set(names) <= set(tools(rpc("tools/list", headers=OPEN)))


def test_production_entry_passes_the_gate(monkeypatch):
    seen = {}
    settings = Settings(auth_mode="gateway", mcp_transport="http")
    monkeypatch.setattr(entry, "get_settings", lambda: settings)
    monkeypatch.setattr(entry, "create_mcp_server", lambda s, check_grant=None: seen.setdefault("grant", check_grant) and None)
    monkeypatch.setattr(entry, "_build_http_app", lambda mcp, s: None)
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: None)
    entry.main()
    assert seen["grant"] is explicit.opened
