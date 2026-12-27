"""Direct, read-only GitHub repository connector for Brahmastra (public & private repos).

Downloads a repository snapshot via the GitHub REST API tarball endpoint into an
isolated temporary directory with strict zip-slip, symlink, and size-cap protections,
so all Module 2 (SAST/taint/secrets/IaC) and Module 8 (dependencies/reachability/KEV)
checks can scan remote repositories without requiring a local clone.
"""

from __future__ import annotations

import io
import json
import os
import re
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

GITHUB_API_BASE = "https://api.github.com"
ALLOWED_GITHUB_HOSTS = frozenset({"api.github.com", "codeload.github.com", "github.com"})
REPO_PART_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
MAX_TARBALL_BYTES = 50 * 1024 * 1024  # 50 MiB download cap
MAX_EXTRACTED_BYTES = 100 * 1024 * 1024  # 100 MiB extracted cap
MAX_EXTRACTED_FILES = 5000


class GitHubConnectorError(RuntimeError):
    """Raised on invalid repo identifier, missing/invalid token, auth failure, or unsafe archive."""


@dataclass
class GitHubRepoSnapshot:
    owner: str
    repo: str
    ref: str
    private: bool
    root_path: Path


def parse_github_repo(raw: str) -> tuple[str, str]:
    """Parse `owner/repo` or `https://github.com/owner/repo` safely."""
    value = raw.strip()
    if value.startswith("http://") or value.startswith("https://"):
        parsed = urllib.parse.urlparse(value)
        if parsed.scheme != "https" or (parsed.hostname or "").lower() not in ("github.com", "www.github.com"):
            raise GitHubConnectorError(f"Only https://github.com/<owner>/<repo> URLs are supported (got: {raw!r}).")
        parts = [p for p in parsed.path.strip("/").split("/") if p]
        if len(parts) < 2:
            raise GitHubConnectorError(f"Invalid GitHub repository URL: {raw!r}.")
        owner, repo = parts[0], parts[1]
    else:
        parts = [p for p in value.strip("/").split("/") if p]
        if len(parts) != 2:
            raise GitHubConnectorError(f"Repository must be in 'owner/repo' format (got: {raw!r}).")
        owner, repo = parts[0], parts[1]

    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo or owner in (".", "..") or repo in (".", ".."):
        raise GitHubConnectorError(f"Invalid GitHub owner/repo: {raw!r}.")
    if not REPO_PART_RE.match(owner) or not REPO_PART_RE.match(repo):
        raise GitHubConnectorError(f"GitHub owner/repo contains disallowed characters: {raw!r}.")
    return owner, repo


def resolve_github_token(token_spec: str | None) -> str | None:
    """Resolve a GitHub token from `env:VAR_NAME`, raw string, or `GITHUB_TOKEN`/`GH_TOKEN`."""
    if token_spec:
        spec = token_spec.strip()
        if spec.startswith("env:"):
            var_name = spec[4:].strip()
            if not var_name:
                raise GitHubConnectorError("Invalid GitHub token reference 'env:': missing variable name.")
            val = os.environ.get(var_name, "").strip()
            if not val:
                raise GitHubConnectorError(
                    f"Environment variable '{var_name}' referenced by 'env:{var_name}' is not set or empty."
                )
            return val
        return spec
    for fallback_var in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = os.environ.get(fallback_var, "").strip()
        if val:
            return val
    return None


class _SafeGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip Authorization on redirects outside trusted GitHub hosts."""

    def __init__(self, allowed_hosts: frozenset[str]) -> None:
        self.allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        dest_host = (urllib.parse.urlparse(newurl).hostname or "").lower()
        if dest_host not in self.allowed_hosts:
            for hdr in ("Authorization", "authorization"):
                new_req.headers.pop(hdr, None)
                new_req.unredirected_hdrs.pop(hdr, None)
        return new_req


def _build_opener(api_base: str) -> urllib.request.OpenerDirector:
    base_host = (urllib.parse.urlparse(api_base).hostname or "").lower()
    allowed = set(ALLOWED_GITHUB_HOSTS)
    if base_host:
        allowed.add(base_host)
    return urllib.request.build_opener(_SafeGitHubRedirectHandler(frozenset(allowed)))


def _read_capped(resp, max_bytes: int) -> bytes:
    buf = bytearray()
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise GitHubConnectorError(f"GitHub response exceeded size limit of {max_bytes} bytes.")
    return bytes(buf)


def fetch_repo_metadata(
    owner: str,
    repo: str,
    *,
    token: str | None = None,
    api_base: str = GITHUB_API_BASE,
    timeout: float = 15.0,
) -> dict:
    """Fetch read-only repository metadata from GitHub REST API."""
    url = f"{api_base.rstrip('/')}/repos/{owner}/{repo}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "Brahmastra-Defensive-Scanner/0.3",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = _build_opener(api_base)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = _read_capped(resp, 2 * 1024 * 1024)
            return json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            raise GitHubConnectorError(
                f"GitHub authentication failed (HTTP 401) for {owner}/{repo}. Check your token."
            ) from exc
        if exc.code == 403:
            raise GitHubConnectorError(
                f"GitHub access denied (HTTP 403) for {owner}/{repo}. Verify repo permissions or rate limits."
            ) from exc
        if exc.code == 404:
            hint = " (private repo requires a token with repo read access)" if not token else ""
            raise GitHubConnectorError(f"GitHub repository not found (HTTP 404): {owner}/{repo}{hint}.") from exc
        raise GitHubConnectorError(f"GitHub API returned HTTP {exc.code} for {owner}/{repo}.") from exc
    except urllib.error.URLError as exc:
        raise GitHubConnectorError(f"Failed to connect to GitHub API: {exc.reason}") from exc


def safe_extract_tarball(
    tar_bytes: bytes,
    dest_dir: Path,
    *,
    max_extracted_bytes: int = MAX_EXTRACTED_BYTES,
    max_files: int = MAX_EXTRACTED_FILES,
) -> Path:
    """Safely extract a GitHub tarball blocking symlinks, hardlinks, zip-slip, and tar bombs."""
    dest_resolved = dest_dir.resolve()
    total_bytes = 0
    file_count = 0

    try:
        tf = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*")
    except tarfile.TarError as exc:
        raise GitHubConnectorError(f"Invalid repository tarball: {exc}") from exc

    with tf:
        for member in tf.getmembers():
            # Reject links, devices, FIFOs
            if member.issym() or member.islnk() or member.isdev():
                raise GitHubConnectorError(f"Unsafe archive entry rejected (link/device): {member.name}")
            name = member.name
            if name.startswith("/") or name.startswith("\\") or ".." in Path(name).parts:
                raise GitHubConnectorError(f"Unsafe archive entry rejected (path traversal): {name}")
            target_path = (dest_resolved / name).resolve()
            try:
                target_path.relative_to(dest_resolved)
            except ValueError as exc:
                raise GitHubConnectorError(f"Unsafe archive entry escaped destination: {name}") from exc

            if member.isdir():
                target_path.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                continue

            file_count += 1
            if file_count > max_files:
                raise GitHubConnectorError(f"Repository exceeds max extracted file limit ({max_files}).")
            total_bytes += max(0, member.size)
            if total_bytes > max_extracted_bytes:
                raise GitHubConnectorError(
                    f"Repository exceeds max extracted size limit ({max_extracted_bytes} bytes)."
                )

            target_path.parent.mkdir(parents=True, exist_ok=True)
            src_f = tf.extractfile(member)
            if src_f is None:
                continue
            with src_f, target_path.open("wb") as out_f:
                while True:
                    chunk = src_f.read(65536)
                    if not chunk:
                        break
                    out_f.write(chunk)

    # Unwrap GitHub's single top-level `<owner>-<repo>-<sha>` directory when present
    entries = [p for p in dest_resolved.iterdir()]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return dest_resolved


@contextmanager
def clone_github_repo_snapshot(
    repo_spec: str,
    *,
    ref: str | None = None,
    token: str | None = None,
    api_base: str = GITHUB_API_BASE,
    timeout: float = 30.0,
) -> Iterator[GitHubRepoSnapshot]:
    """Download and safely extract a GitHub repo snapshot, always cleaning up on exit."""
    owner, repo = parse_github_repo(repo_spec)
    meta = fetch_repo_metadata(owner, repo, token=token, api_base=api_base, timeout=timeout)
    resolved_ref = (ref or meta.get("default_branch") or "main").strip()
    if not resolved_ref or ".." in resolved_ref:
        raise GitHubConnectorError(f"Invalid git ref: {resolved_ref!r}.")

    quoted_ref = urllib.parse.quote(resolved_ref, safe="")
    tar_url = f"{api_base.rstrip('/')}/repos/{owner}/{repo}/tarball/{quoted_ref}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "Brahmastra-Defensive-Scanner/0.3",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(tar_url, headers=headers, method="GET")
    opener = _build_opener(api_base)
    try:
        with opener.open(req, timeout=timeout) as resp:
            tar_bytes = _read_capped(resp, MAX_TARBALL_BYTES)
    except urllib.error.HTTPError as exc:
        raise GitHubConnectorError(
            f"Failed to download tarball for {owner}/{repo}@{resolved_ref} (HTTP {exc.code})."
        ) from exc
    except urllib.error.URLError as exc:
        raise GitHubConnectorError(f"Failed to download repository tarball: {exc.reason}") from exc

    with tempfile.TemporaryDirectory(prefix="brahmastra_gh_") as tmpdir:
        root_path = safe_extract_tarball(tar_bytes, Path(tmpdir))
        yield GitHubRepoSnapshot(
            owner=owner,
            repo=repo,
            ref=resolved_ref,
            private=bool(meta.get("private", False)),
            root_path=root_path,
        )
