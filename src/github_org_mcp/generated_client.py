"""Request adapter for the spec-generated GitHub tools (see tools/generated.py).

- One instance per tool call, built from the same per-request credentials as the hand-written client
  (token + org from the gateway headers); nothing is cached between calls.
- Org binding: every generated tool may only address the organization this connection is bound to.
  /orgs/{org}/... and /repos/{owner}/... with another org/owner are rejected (403) before any request is sent,
  and so is /enterprises/... (enterprise scope cannot be tied to the bound org).
  Account-level paths of the token owner (/user, /notifications, /gists, ...) and public lookups are not org paths.
- Template-aware binding (see guard()): every path variable named org / owner must equal the bound org; username /
  user_id / account_id must be the org itself or a verified member of it; anything else is refused with 403 and no
  request is sent for the operation itself.
- Log and SBOM downloads that answer 302 are followed once, WITHOUT the Authorization header, to an https URL.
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
_FOLLOW = re.compile(r"^/(repos/[^/]+/[^/]+/actions/jobs/[^/]+/(steps/[^/]+/)?logs|repos/[^/]+/[^/]+/dependency-graph/sbom/fetch-report/[^/]+)$")
_ORG_VARS = ("org", "owner", "template_owner", "repo_owner")
# body keys (compared lower-cased without "_" / "-", so newOwner, New_Owner, repository-owners all match) that name an owner/org,
# and keys that hold "owner/repo" qualified names; both are checked at any nesting depth
_BODY_OWNER_KEYS = {"newowner", "organization", "owner", "repositoryowners", "targetlogin", "org"}
_BODY_QUALIFIED_KEYS = {"repositories", "repositorylists", "reponames", "headrepo", "githubrepository", "repository", "fullname", "repositoryfullname"}
_UNBINDABLE = re.compile(
    r"^(/user/installations/[^/]+/repositories/[^/]+|/app/installations/[^/]+(/suspended)?|/app/hook/config|/credentials/revoke"
    r"|/applications/[^/]+/(grant|token))$")
_DL_HOSTS = (".githubusercontent.com", ".github.com", ".blob.core.windows.net")
MAX_DOWNLOAD = 2_000_000
_USER_VARS = ("username", "user_id", "account_id")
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

    def _check_scope(self, path: str, method: str = "GET") -> None:
        if method != "GET" and _UNBINDABLE.match(path):
            raise GitHubError(403, "This operation targets an id or app that cannot be tied to the bound organization")
        if _BLOCKED.match(path):
            raise GitHubError(403, "Enterprise-level endpoints are not available on an org-bound connection")
        for rx, what in ((_ORG_PATH, "org"), (_REPO_PATH, "owner")):
            m = rx.match(path)
            if m and unquote(m.group(1)).lower() != self.org.lower():
                raise GitHubError(403, "%s must equal the organization this connection is bound to" % what)

    async def is_member(self, login: str) -> bool:
        """True only when GitHub answers 204 to 'is <login> a member of the bound org' (cached per instance)."""
        cache = self.__dict__.setdefault("_members", {})
        key = login.lower()
        if key not in cache:
            from urllib.parse import quote
            try:
                async with httpx.AsyncClient(base_url=self._base_url, timeout=httpx.Timeout(30.0)) as http:
                    r = await http.get(f"/orgs/{quote(self.org, safe='')}/members/{quote(login, safe='')}", headers=self._headers())
                cache[key] = r.status_code == 204
            except httpx.HTTPError:
                cache[key] = False
        return cache[key]

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": GITHUB_API_VERSION}

    async def login_of_id(self, user_id: str) -> str | None:
        from urllib.parse import quote
        try:
            async with httpx.AsyncClient(base_url=self._base_url, timeout=httpx.Timeout(30.0)) as http:
                r = await http.get(f"/user/{quote(str(user_id), safe='')}", headers=self._headers())
            return r.json().get("login") if r.status_code == 200 else None
        except (httpx.HTTPError, ValueError, AttributeError):
            return None

    async def request(self, method: str, path: str, **kw: Any) -> Any:
        self._check_scope(path, method)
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
            if st == 302 and method == "GET" and _FOLLOW.match(path):
                return await self._follow(resp.headers.get("Location", ""), timeout)
            if 300 <= st < 400:
                raise GitHubError(st, "GitHub answered with a redirect that is not followed for this endpoint")
            if st < 400:
                return self._body(resp)
            if (st == 429 or (read and st >= 500)) and attempt < MAX_RETRIES:
                await asyncio.sleep(self._delay(resp, attempt))
                continue
            raise GitHubError(st, _message(resp))
        raise GitHubError(599, "Exhausted retries calling GitHub")

    @staticmethod
    def _download_url_ok(url: str) -> bool:
        from urllib.parse import urlsplit
        try:
            u = urlsplit(url)
            host = (u.hostname or "").lower()
            return (u.scheme == "https" and u.username is None and u.password is None and u.port in (None, 443)
                    and any(host.endswith(sfx) for sfx in _DL_HOSTS))
        except ValueError:
            return False

    async def _follow(self, url: str, timeout: httpx.Timeout) -> Any:
        """Fetch a pre-signed download URL: allow-listed https hosts only, no Authorization header, streamed with a byte cap."""
        if not self._download_url_ok(url):
            raise GitHubError(502, "Unexpected redirect target")
        buf, truncated = bytearray(), False
        try:
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as http:
                async with http.stream("GET", url, headers={"Accept": "*/*"}) as r:
                    if r.status_code >= 300:
                        raise GitHubError(502, "Download returned HTTP %d" % r.status_code)
                    ctype = r.headers.get("content-type", "")
                    async for chunk in r.aiter_bytes():
                        buf += chunk
                        if len(buf) > MAX_DOWNLOAD:
                            truncated = True
                            del buf[MAX_DOWNLOAD:]
                            break
        except httpx.HTTPError as exc:
            raise GitHubError(599, "Network error fetching the download (%s)" % type(exc).__name__) from exc
        text = bytes(buf).decode("utf-8", errors="replace")
        if "json" in ctype and not truncated:
            try:
                import json
                return redact(json.loads(text))
            except ValueError:
                pass
        out: dict[str, Any] = {"text": text[:MAX_TEXT]}
        if truncated or len(text) > MAX_TEXT:
            out["truncated"] = True
        return out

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


async def guard(op, kw, client):
    """Template-aware org binding, run before any call of a generated tool (see tools/generated.py)."""
    from .tools.generated import error_envelope
    deny = lambda why: error_envelope("unauthorized", why)  # noqa: E731
    if op["method"] != "GET" and _UNBINDABLE.match(op["path"]):
        return deny("this operation targets an id or app that cannot be tied to the bound organization")
    # artifacts/metadata/*: `repository` is a plain registry repository name, not an owner/repo
    exempt = {"repository"} if "/artifacts/metadata/" in op["path"] else set()
    bad = _body_violation(kw.get("body"), client.org.lower(), exempt)
    if bad:
        return deny(f"body field '{bad}' must refer to the organization this connection is bound to")
    account_scope = op["path"].startswith(("/user/", "/users/"))
    for p in op["params"]:
        if p["loc"] != "path" or kw.get(p["py"]) is None:
            continue
        v, wire = str(kw[p["py"]]), p["wire"]
        if wire in _ORG_VARS:
            if v.lower() != client.org.lower():
                return deny(f"{wire} must equal the organization this connection is bound to")
        elif wire in _USER_VARS and account_scope:
            login = v
            if wire != "username":
                login = await client.login_of_id(v)
                if login is None:
                    return deny(f"{wire} cannot be resolved to a member of the bound organization")
            if login.lower() != client.org.lower() and not await client.is_member(login):
                return deny(f"{wire} must be the bound organization or one of its members")
    return None


def _strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, (list, tuple)):
        for x in v:
            yield from _strings(x)


def _body_violation(o: Any, org: str, exempt: frozenset | set = frozenset()) -> str | None:
    """Name of the first body key (any depth, any case/camel/snake form) whose value targets another owner/org."""
    if isinstance(o, (list, tuple)):
        for x in o:
            r = _body_violation(x, org, exempt)
            if r:
                return r
    elif isinstance(o, dict):
        for k, v in o.items():
            n = re.sub(r"[_\-\s]", "", str(k)).lower()
            if n in _BODY_OWNER_KEYS:
                if any(x.strip().lower() != org for x in _strings(v)):
                    return str(k)
            elif n in _BODY_QUALIFIED_KEYS and n not in exempt:
                for x in _strings(v):
                    if "/" in x and x.strip().split("/", 1)[0].lower() != org:
                        return str(k)
            r = _body_violation(v, org, exempt)
            if r:
                return r
    return None
