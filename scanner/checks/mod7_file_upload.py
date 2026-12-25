"""Module 7: File upload security check using strictly benign marker payloads.

Never uploads executable code or webshells; sends only harmless plain-text
markers with mismatched extensions/MIME types to confirm content-based validation.
"""

from __future__ import annotations

from ..http_client import SafeAsyncClient, auth_headers, build_multipart
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

BENIGN_MARKER = b"BRAHMASTRA_UPLOAD_TEST_HARMLESS_TEXT_MARKER"


class FileUploadSecurityCheck(BaseCheck):
    name = "file_upload_security"
    module = "Module 7"
    requires_live_target = True
    order = 55

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.target_url is not None
        base = ctx.target_url.rstrip("/")
        hdr = auth_headers(cookie=ctx.session_cookie, bearer=ctx.bearer_token)
        upload_url = ctx.upload_endpoint or f"{base}/api/upload"
        findings: list[Finding] = []

        test_cases = [
            ("M7-UP-EXT-MIME", "harmless_test.php", "image/png", "Extension/MIME mismatch accepted"),
            ("M7-UP-DOUBLE-EXT", "harmless_test.php.jpg", "image/jpeg", "Double extension filename accepted"),
            ("M7-UP-POLYGLOT", "harmless_poly.gif", "image/gif", "Non-image content accepted for image extension"),
        ]

        for cid, fname, ctype, title in test_cases:
            payload = (b"GIF89a " + BENIGN_MARKER) if cid.endswith("POLYGLOT") else BENIGN_MARKER
            body, mp_ctype = build_multipart("file", fname, ctype, payload)
            req_hdrs = {**hdr, "Content-Type": mp_ctype}
            resp = await client.post(upload_url, content=body, headers=req_hdrs)
            if resp.status_code == 404:
                break
            if resp.status_code in (200, 201):
                findings.append(
                    make_finding(
                        check_id=cid,
                        title=f"File upload flaw: {title} ({fname})",
                        module=self.module,
                        target=upload_url,
                        standard_key="file_upload_validation",
                        description=(
                            f"Upload endpoint accepted benign marker file `{fname}` with declared "
                            f"Content-Type `{ctype}`, indicating weak content/extension validation."
                        ),
                        evidence=f"HTTP {resp.status_code} snippet: {resp.text[:140]!r}",
                        remediation=(
                            "Validate file magic bytes server-side, strip/randomize filenames, "
                            "enforce allowlisted extensions, and serve uploads with `Content-Disposition: attachment` "
                            "from an isolated non-executable origin."
                        ),
                    )
                )
                # Active lifecycle verification: fetch uploaded marker & verify safe headers, then delete
                if ctx.active_mode:
                    from ..models import extract_nested

                    try:
                        data = resp.json()
                        file_url = extract_nested(data, ("url", "location", "file_url", "download_url", "path"))
                        if not file_url:
                            file_id = extract_nested(data, ("id", "file_id"))
                            if file_id is not None:
                                file_url = f"{upload_url.rstrip('/')}/{file_id}"
                        if isinstance(file_url, str) and file_url.startswith(("http://", "https://", "/")):
                            abs_url = file_url if file_url.startswith("http") else f"{base}{file_url}"
                            done = {"cleaned": False}

                            async def _cleanup_upload(
                                active_client: SafeAsyncClient = client,
                                target_url: str = abs_url,
                                state: dict[str, bool] = done,
                            ) -> None:
                                if not state["cleaned"]:
                                    state["cleaned"] = True
                                    del_r = await active_client.request("DELETE", target_url, headers=hdr)
                                    if del_r.status_code >= 400:
                                        result.errors.append(
                                            f"[Module 7/cleanup] DELETE {target_url} returned HTTP {del_r.status_code}"
                                        )

                            ctx.cleanup_callbacks.append(_cleanup_upload)
                            try:
                                fetch_r = await client.get(abs_url, headers=hdr)
                                disp = fetch_r.header("content-disposition").lower()
                                if fetch_r.status_code == 200 and "attachment" not in disp:
                                    findings.append(
                                        make_finding(
                                            check_id="M7-UP-INLINE-SERVE",
                                            title=f"Uploaded file served inline without Content-Disposition: attachment ({fname})",
                                            module=self.module,
                                            target=abs_url,
                                            standard_key="file_upload_validation",
                                            description="Uploaded test artifact was retrievable without `Content-Disposition: attachment`.",
                                            evidence=f"Content-Type={fetch_r.header('content-type')}, Content-Disposition={disp or '<missing>'}",
                                            remediation="Serve user uploads with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.",
                                        )
                                    )
                            finally:
                                try:
                                    await _cleanup_upload(client, abs_url, done)
                                except Exception as exc:
                                    result.errors.append(f"[Module 7/cleanup] Failed to DELETE {abs_url}: {exc}")
                        else:
                            result.errors.append(
                                f"[Module 7/cleanup] Upload `{fname}` succeeded at {upload_url} "
                                "but response contained no URL/ID for automatic deletion."
                            )
                    except Exception as exc:
                        result.errors.append(f"[Module 7/lifecycle] {type(exc).__name__}: {exc}")

        return findings
