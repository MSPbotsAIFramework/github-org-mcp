"""Request adapter for the spec-generated GitHub tools (see tools/generated.py).

- One instance per tool call, built from the same per-request credentials as the hand-written client
  (token + org from the gateway headers); nothing is cached between calls.
- Org binding: every generated tool may only address the organization this connection is bound to.
  /orgs/{org}/... and /repos/{owner}/... with another org/owner are rejected (403) before any request is sent,
  and so is /enterprises/... (enterprise scope cannot be tied to the bound org).
  Account-level paths of the token owner (/user, /notifications, /gists, ...) and public lookups are not org paths.
- Reads (GET) retry 429/5xx and network errors; every other method retries ONLY on 429, never on 5xx
  or a network error, so a write is never applied twice.
- Secret-looking fields (token, secret, password, private key values) are redacted from every response.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import unquote

import httpx

from .api_client import DEFAULT_BASE_URL, GITHUB_API_VERSION, GitHubError

MAX_RETRIES = 3
MAX_BACKOFF_SECONDS = 20.0
MAX_TEXT = 24000
_ORG_PATH = re.compile(r"^/orgs/([^/]+)(?:/|$)")
_REPO_PATH = re.compile(r"^/repos/([^/]+)(?:/|$)")
_BLOCKED = re.compile(r"^/enterprises(?:/|$)")
_SECRET_KEY = re.compile(
    r"(secret|password|passwd|private_key|passphrase|access_token|refresh_token|bearer_token|^token$|^encoded_jit_config$"
    r"|^key$|api_key|signing_key|client_secret)",
    re.IGNORECASE,
)
_SAFE_KEY = re.compile(r"^(has_|is_|needs_)|(_masked|_required|_state|_protected|_set|_url|_type|_at|_name|_id)$", re.IGNORECASE)
REDACTED = "[redacted]"


def redact(o: Any) -> Any:
    """Replace credential-looking string values; flags, booleans and masked values are left alone."""
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            if isinstance(v, str) and v and _SECRET_KEY.search(k) and not _SAFE_KEY.search(k) and set(v) != {"*"}:
                out[k] = REDACTED
            else:
                out[k] = redact(v)
        return out
    if isinstance(o, list):
        return [redact(v) for v in o]
    return o


def _message(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return "GitHub returned HTTP %d" % resp.status_code
    if isinstance(body, dict) and body.get("message"):
        return str(body["message"])[:300]
    return "GitHub returned HTTP %d" % resp.status_code


class GeneratedClient:
    def __init__(self, token: str, org: str, base_url: str = DEFAULT_BASE_URL):
        self._token = token
        self.org = org
        self._base_url = base_url.rstrip("/")

    def _check_scope(self, path: str) -> None:
        if _BLOCKED.match(path):
            raise GitHubError(403, "Enterprise-level endpoints are not available on an org-bound connection")
        for rx, what in ((_ORG_PATH, "org"), (_REPO_PATH, "owner")):
            m = rx.match(path)
            if m and unquote(m.group(1)).lower() != self.org.lower():
                raise GitHubError(403, "%s must equal the organization this connection is bound to" % what)

    async def request(self, method: str, path: str, **kw: Any) -> Any:
        self._check_scope(path)
        return await self._send(method, path, **kw)

    async def _send(self, method: str, path: str, *, params=None, json_body=None, headers=None, form_body=None,
                    multipart_body=None, content=None, content_type=None, **_unused: Any) -> Any:
        if not path.startswith("/"):
            raise GitHubError(400, "Invalid path")
        hdrs = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            **(headers or {}),
        }
        kw: dict[str, Any] = {"params": params, "headers": hdrs}
        if json_body is not None:
            kw["json"] = json_body
        elif form_body is not None:
            kw["data"] = form_body
        elif multipart_body is not None:
            kw["files"] = {k: (None, str(v)) for k, v in multipart_body.items()}
        elif content is not None:
            kw["content"] = content.encode() if isinstance(content, str) else content
            if content_type:
                hdrs["Content-Type"] = content_type
        read = method == "GET" and not _unused.get("side_effect")
        timeout = httpx.Timeout(connect=10.0, read=60.0, write=60.0, pool=60.0)
        for attempt in range(MAX_RETRIES + 1):
            try:
                async with httpx.AsyncClient(base_url=self._base_url, timeout=timeout) as http:
                    resp = await http.request(method, path, **kw)
            except httpx.HTTPError as exc:
                if not read or attempt == MAX_RETRIES:
                    raise GitHubError(599, "Network error calling GitHub (%s)" % type(exc).__name__) from exc
                await asyncio.sleep(self._backoff(attempt))
                continue
            st = resp.status_code
            if st < 400:
                return self._body(resp)
            if (st == 429 or (read and st >= 500)) and attempt < MAX_RETRIES:
                await asyncio.sleep(self._delay(resp, attempt))
                continue
            raise GitHubError(st, _message(resp))
        raise GitHubError(599, "Exhausted retries calling GitHub")

    @staticmethod
    def _body(resp: httpx.Response) -> Any:
        if resp.status_code == 204 or not resp.content:
            return {}
        if "json" not in resp.headers.get("content-type", "json"):
            return {"content_type": resp.headers.get("content-type", ""), "text": resp.text[:MAX_TEXT]}
        try:
            return redact(resp.json())
        except ValueError:
            return {"text": resp.text[:MAX_TEXT]}

    @staticmethod
    def _backoff(attempt: int) -> float:
        return min(float(2 ** attempt), MAX_BACKOFF_SECONDS)

    def _delay(self, resp: httpx.Response, attempt: int) -> float:
        ra = resp.headers.get("Retry-After")
        if ra:
            try:
                return min(float(ra), MAX_BACKOFF_SECONDS)
            except ValueError:
                pass
        return self._backoff(attempt)
