from typing import Any

import httpx

DEFAULT_BASE_URL = "https://api.github.com"
GITHUB_API_VERSION = "2022-11-28"


class GitHubError(Exception):
    def __init__(self, status_code: int, message: str):
        self.status_code = status_code
        super().__init__(f"GitHub API error {status_code}: {message}")


class WriteOutcomeError(GitHubError):
    """A change whose result is unknown (code outcome_unknown, never retryable) or that was not run (429, retryable)."""

    write = True

    def __init__(self, status: int, why: str, executed: bool):
        super().__init__(status, why)
        self.executed_unknown = executed
        self._code = "outcome_unknown" if executed else "rate_limited"
        self.refused = not executed
        self.retryable = not executed
        if executed:
            self.note = ("The change may have been executed (no clear answer from GitHub: %s). "
                         "Check the current state first; do not repeat it blindly." % why)
        else:
            self.note = "Not executed: GitHub rate limit reached. Nothing was changed; wait a little and send it again."

    def to_envelope(self) -> str:
        import json
        err = {"code": self._code, "message": self.note, "retryable": self.retryable, "http_status": self.status_code}
        return json.dumps({"error": err}, ensure_ascii=False)


class GitHubClient:
    """Async httpx client wrapping the GitHub REST API for one org, scoped to one request.

    The OAuth access token is supplied by the caller (OAuth flow is handled upstream)
    and mapped to the ``Authorization: Bearer <token>`` header GitHub expects. The org
    slug is carried on the instance so tools can build ``/orgs/{org}/...`` paths.
    """

    def __init__(
        self,
        token: str,
        org: str,
        base_url: str = DEFAULT_BASE_URL,
    ):
        self._token = token
        self.org = org
        self._base_url = base_url.rstrip("/")

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
        }

    def _clean_params(self, params: dict | None) -> dict:
        if not params:
            return {}
        return {k: v for k, v in params.items() if v is not None}

    async def get(self, path: str, params: dict | None = None) -> Any:
        async with httpx.AsyncClient() as client:
            resp = await client.get(
                f"{self._base_url}{path}",
                headers=self._headers(),
                params=self._clean_params(params),
            )
            self._raise_for_status(resp)
            return resp.json() if resp.status_code != 204 else None

    async def post(self, path: str, body: Any = None) -> Any:
        return await self._change("POST", path, body)

    async def put(self, path: str, body: Any = None) -> Any:
        return await self._change("PUT", path, body)

    async def delete(self, path: str) -> Any:
        return await self._change("DELETE", path, None)

    async def _change(self, method: str, path: str, body: Any) -> Any:
        """Send a change once (no retry, no redirect). Anything but a clear answer is reported as unknown."""
        kw: dict[str, Any] = {"headers": self._headers()}
        if body is not None:
            kw["json"] = body
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.request(method, f"{self._base_url}{path}", **kw)
        except httpx.HTTPError as exc:
            raise WriteOutcomeError(599, "network error or timeout (%s)" % type(exc).__name__, True) from exc
        st = resp.status_code
        if st == 429:
            raise WriteOutcomeError(429, "rate limited", False)
        if st >= 500 or st == 408 or 300 <= st < 400:
            raise WriteOutcomeError(st, "HTTP %d" % st, True)
        self._raise_for_status(resp)
        if st == 204:
            return None
        if not resp.content.strip():
            raise WriteOutcomeError(st, "empty response", True)
        try:
            return resp.json()
        except ValueError as exc:
            raise WriteOutcomeError(st, "response is not JSON", True) from exc

    def _raise_for_status(self, resp: httpx.Response) -> None:
        if resp.status_code >= 400:
            try:
                detail = resp.json()
            except Exception:
                detail = resp.text
            raise GitHubError(resp.status_code, str(detail))
