"""Module 12: Authorization testing for Firestore Security Rules (Emulator-only).

Tests Firestore Security Rules strictly against a loopback Firestore Emulator
and a `demo-` project ID using emulator-only owner and unsigned JWT tokens.
Never accepts real credentials, never targets production hosts, and never
overwrites the user's rules file.
"""

from __future__ import annotations

import base64
import json
import time
import tomllib
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..http_client import SafeAsyncClient
from ..models import (
    Finding,
    ScanContext,
    ScanResult,
    format_request_proof,
    format_response_proof,
    make_finding,
)
from .base import BaseCheck

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
VALID_ACCESS_MODES: frozenset[str] = frozenset({"owner", "public_read", "public", "shared"})
ALLOW_STATUSES: frozenset[int] = frozenset({200, 201, 204})
DENY_STATUSES: frozenset[int] = frozenset({401, 403})


class FirestoreConfigError(ValueError):
    """Raised when Firestore rules config is missing, invalid, or ambiguous."""


class FirestoreSafetyError(ValueError):
    """Raised when Firestore emulator host or project_id fails safety checks."""


@dataclass
class CollectionRule:
    """Explicit authorization expectation for one Firestore collection path."""

    path: str
    access: str  # "owner" | "public_read" | "public" | "shared"
    owner_field: str | None = None
    owner_path_segment: str | None = None
    protected_fields: list[str] = field(default_factory=list)
    allowed_update_fields: list[str] = field(default_factory=list)
    shared_uids: list[str] = field(default_factory=list)
    sample_data: dict[str, str | int | float | bool] = field(default_factory=dict)


@dataclass
class FirestoreConfig:
    """Parsed and safety-validated TOML configuration for Module 12."""

    project_id: str
    emulator_host: str = "127.0.0.1"
    emulator_port: int = 8080
    collections: list[CollectionRule] = field(default_factory=list)
    user_a_uid: str = "alice"
    user_b_uid: str = "bob"
    user_a_email: str = "alice@demo.local"
    user_b_email: str = "bob@demo.local"

    @property
    def base_url(self) -> str:
        host = (
            f"[{self.emulator_host}]"
            if ":" in self.emulator_host and not self.emulator_host.startswith("[")
            else self.emulator_host
        )
        return f"http://{host}:{self.emulator_port}"

    @property
    def docs_root(self) -> str:
        return f"{self.base_url}/v1/projects/{self.project_id}/databases/(default)/documents"

    @property
    def rules_endpoint(self) -> str:
        return f"{self.base_url}/emulator/v1/projects/{self.project_id}:securityRules"


def _normalize_host(raw_host: str) -> str:
    return raw_host.strip().strip("[]").lower()


def validate_emulator_safety(project_id: str, emulator_host: str, emulator_port: int) -> None:
    """Enforce loopback-only emulator host and `demo-` project ID."""
    pid = (project_id or "").strip()
    if not pid.startswith("demo-") or len(pid) <= len("demo-"):
        raise FirestoreSafetyError(
            f"Refusing to run: Firestore project_id '{pid}' must start with 'demo-' (emulator-only safety lock)."
        )
    norm_host = _normalize_host(emulator_host or "")
    if norm_host not in LOOPBACK_HOSTS:
        raise FirestoreSafetyError(
            f"Refusing to run: Firestore emulator host '{emulator_host}' is not loopback "
            "(allowed: 127.0.0.1, localhost, ::1)."
        )
    if not (1 <= int(emulator_port) <= 65535):
        raise FirestoreSafetyError(f"Invalid emulator_port: {emulator_port}")


def load_firestore_config(path: str | Path) -> FirestoreConfig:
    """Parse and validate a TOML `--rules-config` file using stdlib `tomllib`."""
    cfg_path = Path(path)
    if not cfg_path.is_file():
        raise FirestoreConfigError(f"Firestore rules config file not found: {cfg_path}")

    try:
        data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise FirestoreConfigError(f"Failed to parse TOML config {cfg_path}: {exc}") from exc

    project_id = str(data.get("project_id", "")).strip()
    emulator_host = str(data.get("emulator_host", "127.0.0.1")).strip()
    emulator_port = int(data.get("emulator_port", 8080))
    validate_emulator_safety(project_id, emulator_host, emulator_port)

    raw_collections = data.get("collections")
    if not isinstance(raw_collections, list) or not raw_collections:
        raise FirestoreConfigError(
            "Config must declare at least one [[collections]] entry with explicit intended access."
        )

    collections: list[CollectionRule] = []
    for idx, item in enumerate(raw_collections):
        if not isinstance(item, dict):
            raise FirestoreConfigError(f"[[collections]] entry #{idx + 1} must be a table.")
        col_path = str(item.get("path", "")).strip().strip("/")
        if not col_path:
            raise FirestoreConfigError(f"[[collections]] entry #{idx + 1} is missing 'path'.")
        access = str(item.get("access", "")).strip().lower()
        if access not in VALID_ACCESS_MODES:
            raise FirestoreConfigError(
                f"[[collections]] '{col_path}' must declare explicit access in {sorted(VALID_ACCESS_MODES)}; "
                f"got '{access or '<missing>'}'. Module 12 never guesses intended access."
            )
        owner_field = item.get("owner_field")
        owner_seg = item.get("owner_path_segment")
        owner_field_s = str(owner_field).strip() if owner_field else None
        owner_seg_s = str(owner_seg).strip() if owner_seg else None

        if access in ("owner", "shared") and not owner_field_s and not owner_seg_s:
            raise FirestoreConfigError(
                f"[[collections]] '{col_path}' with access='{access}' must set 'owner_field' or 'owner_path_segment'."
            )
        if owner_seg_s and f"{{{owner_seg_s}}}" not in col_path:
            raise FirestoreConfigError(
                f"[[collections]] '{col_path}' sets owner_path_segment='{owner_seg_s}', "
                f"but '{{{owner_seg_s}}}' does not appear in path."
            )

        protected = [str(f).strip() for f in item.get("protected_fields", []) if str(f).strip()]
        allowed_upd = [str(f).strip() for f in item.get("allowed_update_fields", []) if str(f).strip()]
        shared_uids = [str(u).strip() for u in item.get("shared_uids", []) if str(u).strip()]
        sample_data = dict(item.get("sample_data", {})) if isinstance(item.get("sample_data"), dict) else {}

        collections.append(
            CollectionRule(
                path=col_path,
                access=access,
                owner_field=owner_field_s,
                owner_path_segment=owner_seg_s,
                protected_fields=protected,
                allowed_update_fields=allowed_upd,
                shared_uids=shared_uids,
                sample_data=sample_data,
            )
        )

    users = data.get("users", {}) if isinstance(data.get("users"), dict) else {}
    return FirestoreConfig(
        project_id=project_id,
        emulator_host=_normalize_host(emulator_host),
        emulator_port=emulator_port,
        collections=collections,
        user_a_uid=str(users.get("user_a_uid", "alice")),
        user_b_uid=str(users.get("user_b_uid", "bob")),
        user_a_email=str(users.get("user_a_email", "alice@demo.local")),
        user_b_email=str(users.get("user_b_email", "bob@demo.local")),
    )


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_emulator_jwt(project_id: str, uid: str, email: str) -> str:
    """Create an emulator-only unsigned (`alg: none`) JWT for test actors."""
    now = int(time.time())
    header = {"alg": "none", "typ": "JWT"}
    payload = {
        "iss": f"https://securetoken.google.com/{project_id}",
        "aud": project_id,
        "auth_time": now,
        "user_id": uid,
        "sub": uid,
        "iat": now,
        "exp": now + 3600,
        "email": email,
        "email_verified": True,
        "firebase": {"identities": {"email": [email]}, "sign_in_provider": "password"},
    }
    return f"{_b64url(json.dumps(header).encode())}.{_b64url(json.dumps(payload).encode())}."


def to_firestore_value(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"booleanValue": value}
    if isinstance(value, int):
        return {"integerValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if value is None:
        return {"nullValue": None}
    return {"stringValue": str(value)}


def to_firestore_fields(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {k: to_firestore_value(v) for k, v in data.items()}


def _resolve_collection_path(rule: CollectionRule, uid: str) -> str:
    path = rule.path
    if rule.owner_path_segment:
        path = path.replace(f"{{{rule.owner_path_segment}}}", uid)
    return path


def _expected_allow(rule: CollectionRule, actor: str, operation: str, cfg: FirestoreConfig) -> bool:
    """Determine explicit expected allow/deny outcome from user config (never guessed)."""
    if actor == "user_a":
        if operation == "update_protected":
            return False
        return True
    if rule.access == "public":
        return True
    if rule.access == "public_read":
        return operation in ("get", "list")
    if rule.access == "shared":
        if actor == "user_b" and cfg.user_b_uid in rule.shared_uids:
            return True
        return False
    # access == "owner"
    return False


async def load_rules_into_emulator(
    client: SafeAsyncClient,
    cfg: FirestoreConfig,
    rules_text: str,
    rules_name: str = "firestore.rules",
) -> tuple[bool, str]:
    """Load rules text into the Firestore Emulator via its REST admin endpoint."""
    try:
        resp = await client.request(
            "PUT",
            cfg.rules_endpoint,
            json_body={"rules": {"files": [{"name": rules_name, "content": rules_text}]}},
        )
        if resp.status_code in ALLOW_STATUSES:
            return True, ""
        return False, f"HTTP {resp.status_code}: {resp.text[:240]}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _build_curl_proof(method: str, url: str, actor: str, body: dict[str, Any] | None = None) -> str:
    parts = [f"curl -X {method} '{url}'"]
    if actor != "anonymous":
        parts.append("-H 'Authorization: Bearer <emulator-jwt>'")
    if body is not None:
        parts.append("-H 'Content-Type: application/json'")
        parts.append(f"-d '{json.dumps(body)}'")
    return " \\\n  ".join(parts)


async def run_matrix(
    client: SafeAsyncClient,
    cfg: FirestoreConfig,
    result: ScanResult,
    cleanup_callbacks: list[Any] | None = None,
    phase: str = "baseline",
) -> tuple[list[Finding], int, int]:
    """Execute the full authorization test matrix against the currently loaded rules.

    Returns (findings, checks_executed, untested_count).
    """
    owner_hdr = {"Authorization": "Bearer owner"}
    tok_a = make_emulator_jwt(cfg.project_id, cfg.user_a_uid, cfg.user_a_email)
    tok_b = make_emulator_jwt(cfg.project_id, cfg.user_b_uid, cfg.user_b_email)
    actor_headers: dict[str, dict[str, str]] = {
        "user_a": {"Authorization": f"Bearer {tok_a}"},
        "user_b": {"Authorization": f"Bearer {tok_b}"},
        "anonymous": {},
    }

    findings: list[Finding] = []
    checks_executed = 0
    untested = 0

    for rule in cfg.collections:
        col_path = _resolve_collection_path(rule, cfg.user_a_uid)
        col_url = f"{cfg.docs_root}/{col_path}"
        seed_id = f"brahmastra_seed_{uuid.uuid4().hex[:8]}"
        seed_url = f"{col_url}/{seed_id}"

        base_doc: dict[str, Any] = {"note": "brahmastra_seed_value", **rule.sample_data}
        if rule.owner_field:
            base_doc[rule.owner_field] = cfg.user_a_uid
        for pf in rule.protected_fields:
            base_doc.setdefault(pf, "user")
        upd_field = rule.allowed_update_fields[0] if rule.allowed_update_fields else "note"
        if upd_field not in base_doc:
            base_doc[upd_field] = "initial"

        # 1. Seed User A's document using emulator owner token
        seed_resp = await client.request(
            "PATCH",
            seed_url,
            json_body={"fields": to_firestore_fields(base_doc)},
            headers=owner_hdr,
        )
        if seed_resp.status_code not in ALLOW_STATUSES:
            untested += 1
            result.errors.append(
                f"[Module 12/untested] Failed to seed {seed_url} (HTTP {seed_resp.status_code}): {seed_resp.text[:160]}"
            )
            continue

        # Register idempotent cleanup for the seeded doc
        cleaned_urls: list[str] = [seed_url]

        async def _cleanup_seeded(active_client: SafeAsyncClient = client, urls: list[str] = cleaned_urls) -> None:
            for u in list(urls):
                r = await active_client.request("DELETE", u, headers=owner_hdr)
                if r.status_code not in (200, 204, 404):
                    result.errors.append(f"[Module 12/cleanup] DELETE {u} returned HTTP {r.status_code}")

        if cleanup_callbacks is not None:
            cleanup_callbacks.append(_cleanup_seeded)

        try:
            # 2. Test User B and Anonymous: get, list, create, update, delete
            for actor in ("user_b", "anonymous"):
                hdr = actor_headers[actor]
                new_id = f"brahmastra_{actor}_{uuid.uuid4().hex[:6]}"
                new_url = f"{col_url}/{new_id}"
                create_body = {"fields": to_firestore_fields({**base_doc, "note": f"created_by_{actor}"})}
                update_body = {"fields": to_firestore_fields({upd_field: f"tampered_by_{actor}"})}
                ops = [
                    ("get", "GET", seed_url, None),
                    ("list", "GET", col_url, None),
                    ("create", "POST", f"{col_url}?documentId={new_id}", create_body),
                    ("update", "PATCH", f"{seed_url}?updateMask.fieldPaths={upd_field}", update_body),
                    ("delete", "DELETE", seed_url, None),
                ]
                for op_name, method, req_url, body in ops:
                    checks_executed += 1
                    resp = await client.request(method, req_url, json_body=body, headers=hdr)
                    if op_name == "create" and resp.status_code in ALLOW_STATUSES:
                        cleaned_urls.append(new_url)
                    if op_name == "delete" and resp.status_code in ALLOW_STATUSES:
                        # Re-seed so subsequent checks aren't testing a missing doc
                        await client.request(
                            "PATCH", seed_url, json_body={"fields": to_firestore_fields(base_doc)}, headers=owner_hdr
                        )
                    allowed = resp.status_code in ALLOW_STATUSES
                    expected_allow = _expected_allow(rule, actor, op_name, cfg)
                    if allowed != expected_allow:
                        std_key = "idor_bola" if actor == "user_b" else "privilege_escalation"
                        expected_str = "allow" if expected_allow else "deny"
                        actual_str = "allow" if allowed else f"deny (HTTP {resp.status_code})"
                        cid = f"M12-FS-{actor.upper()}-{op_name.upper()}"
                        findings.append(
                            make_finding(
                                check_id=cid,
                                title=(
                                    f"Firestore rule flaw: {actor} {op_name} "
                                    f"on `{col_path}` ({'allowed unexpectedly' if allowed else 'denied unexpectedly'})"
                                ),
                                module="Module 12",
                                target=req_url,
                                standard_key=std_key,
                                confidence="confirmed",
                                request_proof=_build_curl_proof(method, req_url, actor, body),
                                response_proof=format_response_proof(resp),
                                description=(
                                    f"Actor `{actor}` performed `{op_name}` on `{col_path}`. "
                                    f"Expected: {expected_str}. Actual: {actual_str}."
                                ),
                                evidence=f"phase={phase} actor={actor} op={op_name} expected={expected_str} actual={actual_str}",
                                remediation="Restrict Firestore Security Rules to authenticated owners and validate allowed fields.",
                                metadata={
                                    "actor": actor,
                                    "operation": op_name,
                                    "collection": col_path,
                                    "expected": expected_str,
                                    "actual": actual_str,
                                    "phase": phase,
                                },
                            )
                        )

            # 3. Protected field escalation checks (User A attempting to CREATE or UPDATE protected_fields)
            hdr_a = actor_headers["user_a"]
            for pfield in rule.protected_fields:
                # 3a. Create-with-protected-field escalation check
                checks_executed += 1
                esc_id = f"brahmastra_esc_{uuid.uuid4().hex[:6]}"
                esc_create_url = f"{col_url}?documentId={esc_id}"
                esc_doc = {**base_doc, pfield: "admin"}
                esc_body = {"fields": to_firestore_fields(esc_doc)}
                esc_resp = await client.request("POST", esc_create_url, json_body=esc_body, headers=hdr_a)
                if esc_resp.status_code in ALLOW_STATUSES:
                    cleaned_urls.append(f"{col_url}/{esc_id}")
                    findings.append(
                        make_finding(
                            check_id=f"M12-FS-CREATE-PROTECTED-{pfield.upper()}",
                            title=f"Firestore rule flaw: owner created document with protected field `{pfield}` on `{col_path}`",
                            module="Module 12",
                            target=esc_create_url,
                            standard_key="mass_assignment",
                            confidence="confirmed",
                            request_proof=_build_curl_proof("POST", esc_create_url, "user_a", esc_body),
                            response_proof=format_response_proof(esc_resp),
                            description=(
                                f"Owner (`user_a`) created a document setting protected field `{pfield}` to `'admin'` on `{col_path}`. "
                                "Expected: deny. Actual: allow."
                            ),
                            evidence=f"phase={phase} actor=user_a op=create_protected:{pfield} expected=deny actual=allow",
                            remediation=f"Block setting `{pfield}` on create using `!request.resource.data.keys().hasAny(['{pfield}'])`.",
                            metadata={
                                "actor": "user_a",
                                "operation": f"create_protected:{pfield}",
                                "collection": col_path,
                                "expected": "deny",
                                "actual": "allow",
                                "phase": phase,
                            },
                        )
                    )

                # 3b. Update-protected-field escalation check
                checks_executed += 1
                pf_url = f"{seed_url}?updateMask.fieldPaths={pfield}"
                pf_body = {"fields": to_firestore_fields({pfield: "admin"})}
                pf_resp = await client.request("PATCH", pf_url, json_body=pf_body, headers=hdr_a)
                allowed = pf_resp.status_code in ALLOW_STATUSES
                if allowed:
                    findings.append(
                        make_finding(
                            check_id=f"M12-FS-PROTECTED-{pfield.upper()}",
                            title=f"Firestore rule flaw: owner escalated protected field `{pfield}` on `{col_path}`",
                            module="Module 12",
                            target=pf_url,
                            standard_key="mass_assignment",
                            confidence="confirmed",
                            request_proof=_build_curl_proof("PATCH", pf_url, "user_a", pf_body),
                            response_proof=format_response_proof(pf_resp),
                            description=(
                                f"Owner (`user_a`) modified protected field `{pfield}` on `{col_path}`. "
                                "Expected: deny. Actual: allow."
                            ),
                            evidence=f"phase={phase} actor=user_a op=update_protected:{pfield} expected=deny actual=allow",
                            remediation=f"Block changes to `{pfield}` using `!request.resource.data.diff(resource.data).affectedKeys().hasAny(['{pfield}'])`.",
                            metadata={
                                "actor": "user_a",
                                "operation": f"update_protected:{pfield}",
                                "collection": col_path,
                                "expected": "deny",
                                "actual": "allow",
                                "phase": phase,
                            },
                        )
                    )

            # 4. Legitimate owner access checks (must STILL work)
            own_new_id = f"brahmastra_own_{uuid.uuid4().hex[:6]}"
            own_new_url = f"{col_url}/{own_new_id}"
            # Omit protected_fields from legitimate owner create so strict rules allow normal signup/create
            own_doc = {k: v for k, v in base_doc.items() if k not in rule.protected_fields}
            own_doc["note"] = "owner_create"
            own_create_body = {"fields": to_firestore_fields(own_doc)}
            own_upd_body = {"fields": to_firestore_fields({upd_field: "owner_updated"})}

            # For owner_field rules, Firestore requires list queries to filter by owner_field via :runQuery
            if rule.owner_field and rule.access in ("owner", "shared"):
                parent_path, _, collection_id = col_path.rpartition("/")
                query_parent = f"{cfg.docs_root}/{parent_path}" if parent_path else cfg.docs_root
                list_url = f"{query_parent}:runQuery"
                list_method = "POST"
                list_body: dict[str, Any] | None = {
                    "structuredQuery": {
                        "from": [{"collectionId": collection_id}],
                        "where": {
                            "fieldFilter": {
                                "field": {"fieldPath": rule.owner_field},
                                "op": "EQUAL",
                                "value": {"stringValue": cfg.user_a_uid},
                            }
                        },
                    }
                }
            else:
                list_url = col_url
                list_method = "GET"
                list_body = None

            owner_ops = [
                ("get", "GET", seed_url, None),
                ("list", list_method, list_url, list_body),
                ("create", "POST", f"{col_url}?documentId={own_new_id}", own_create_body),
                ("update", "PATCH", f"{seed_url}?updateMask.fieldPaths={upd_field}", own_upd_body),
                ("delete", "DELETE", own_new_url, None),
            ]
            for op_name, method, req_url, body in owner_ops:
                checks_executed += 1
                resp = await client.request(method, req_url, json_body=body, headers=hdr_a)
                if op_name == "create" and resp.status_code in ALLOW_STATUSES:
                    cleaned_urls.append(own_new_url)
                if resp.status_code not in ALLOW_STATUSES:
                    findings.append(
                        make_finding(
                            check_id=f"M12-FS-OWNER-DENIED-{op_name.upper()}",
                            title=f"Firestore rule regression: owner denied `{op_name}` on `{col_path}`",
                            module="Module 12",
                            target=req_url,
                            standard_key="idor_bola",
                            confidence="confirmed",
                            request_proof=_build_curl_proof(method, req_url, "user_a", body),
                            response_proof=format_response_proof(resp),
                            description=(
                                f"Legitimate owner (`user_a`) was denied `{op_name}` on `{col_path}`. "
                                f"Expected: allow. Actual: deny (HTTP {resp.status_code})."
                            ),
                            evidence=f"phase={phase} actor=user_a op={op_name} expected=allow actual=deny (HTTP {resp.status_code})",
                            remediation="Ensure owner rules allow authenticated owners to manage their own documents.",
                            severity_override="MEDIUM",
                            cvss_override=5.3,
                            metadata={
                                "actor": "user_a",
                                "operation": op_name,
                                "collection": col_path,
                                "expected": "allow",
                                "actual": f"deny (HTTP {resp.status_code})",
                                "phase": phase,
                            },
                        )
                    )
        finally:
            await _cleanup_seeded(client, cleaned_urls)

    return findings, checks_executed, untested


def generate_minimal_fix_rules(
    cfg: FirestoreConfig,
    failing_collections: set[str] | None = None,
) -> str:
    """Generate a targeted Firestore Security Rules snippet for failing collections only."""
    blocks: list[str] = []
    for rule in cfg.collections:
        if failing_collections is not None:
            resolved = _resolve_collection_path(rule, cfg.user_a_uid)
            if rule.path not in failing_collections and resolved not in failing_collections:
                continue
        match_path = f"/{rule.path}/{{docId}}"
        protected_guard = ""
        create_protected_guard = ""
        if rule.protected_fields:
            pf_list = ", ".join(f"'{p}'" for p in rule.protected_fields)
            protected_guard = f"\n        && !request.resource.data.diff(resource.data).affectedKeys().hasAny([{pf_list}])"
            create_protected_guard = f"\n        && !request.resource.data.keys().hasAny([{pf_list}])"

        if rule.access == "public":
            block = f"""    match {match_path} {{
      allow read, write: if true;
    }}"""
        elif rule.access == "public_read":
            owner_expr = (
                f"request.auth.uid == {rule.owner_path_segment}"
                if rule.owner_path_segment
                else f"resource.data.{rule.owner_field} == request.auth.uid"
                if rule.owner_field
                else "request.auth != null"
            )
            create_expr = (
                f"request.auth.uid == {rule.owner_path_segment}"
                if rule.owner_path_segment
                else f"request.resource.data.{rule.owner_field} == request.auth.uid"
                if rule.owner_field
                else "request.auth != null"
            )
            block = f"""    match {match_path} {{
      allow get, list: if true;
      allow create: if request.auth != null && {create_expr}{create_protected_guard};
      allow update: if request.auth != null && {owner_expr}{protected_guard};
      allow delete: if request.auth != null && {owner_expr};
    }}"""
        elif rule.access == "shared":
            uids = ", ".join(f"'{u}'" for u in rule.shared_uids)
            owner_expr = (
                f"request.auth.uid == {rule.owner_path_segment}"
                if rule.owner_path_segment
                else f"resource.data.{rule.owner_field} == request.auth.uid"
            )
            create_expr = (
                f"request.auth.uid == {rule.owner_path_segment}"
                if rule.owner_path_segment
                else f"request.resource.data.{rule.owner_field} == request.auth.uid"
            )
            shared_expr = f"({owner_expr} || request.auth.uid in [{uids}])"
            shared_create = f"({create_expr} || request.auth.uid in [{uids}])"
            block = f"""    match {match_path} {{
      allow get, list: if request.auth != null && {shared_expr};
      allow create: if request.auth != null && {shared_create}{create_protected_guard};
      allow update: if request.auth != null && {shared_expr}{protected_guard};
      allow delete: if request.auth != null && {shared_expr};
    }}"""
        else:
            # access == "owner"
            if rule.owner_path_segment:
                cond = f"request.auth != null && request.auth.uid == {rule.owner_path_segment}"
                block = f"""    match {match_path} {{
      allow get, list: if {cond};
      allow create: if {cond}{create_protected_guard};
      allow update: if {cond}{protected_guard};
      allow delete: if {cond};
    }}"""
            else:
                of = rule.owner_field
                block = f"""    match {match_path} {{
      allow get, list: if request.auth != null && resource.data.{of} == request.auth.uid;
      allow create: if request.auth != null && request.resource.data.{of} == request.auth.uid{create_protected_guard};
      allow update: if request.auth != null
        && resource.data.{of} == request.auth.uid
        && request.resource.data.{of} == resource.data.{of}{protected_guard};
      allow delete: if request.auth != null && resource.data.{of} == request.auth.uid;
    }}"""
        blocks.append(block)

    joined = "\n".join(blocks)
    return (
        "// SUGGESTED RULE SNIPPET ONLY — DO NOT REPLACE YOUR FULL firestore.rules WHOLESALE.\n"
        "// Merge only the match blocks below into your existing rules file so you do not drop\n"
        "// other collections, helper functions, or custom field validations.\n"
        "rules_version = '2';\n"
        "service cloud.firestore {\n"
        "  match /databases/{database}/documents {\n"
        f"{joined}\n"
        "  }\n"
        "}\n"
    )


def resolve_fix_output_path(rules_path: Path, explicit_out: str | None = None) -> Path:
    """Choose a safe output path for the suggested fix without ever overwriting the input."""
    candidate = Path(explicit_out) if explicit_out else rules_path.with_name(f"{rules_path.stem}.fixed.rules")
    if candidate.resolve() == rules_path.resolve():
        candidate = rules_path.with_name(f"{rules_path.stem}.fixed.rules")
    return candidate


class FirestoreRulesCheck(BaseCheck):
    """Module 12 check plugin for Firestore Security Rules via the local Emulator."""

    name = "firestore_rules_authz"
    module = "Module 12"
    order = 95

    def is_applicable(self, ctx: ScanContext) -> bool:
        return bool(ctx.firestore_rules_path or ctx.firestore_config_path)

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        if not ctx.firestore_rules_path or not ctx.firestore_config_path:
            result.errors.append(
                "[Module 12/setup] Both --firestore-rules and --rules-config are required."
            )
            return []

        rules_path = Path(ctx.firestore_rules_path)
        if not rules_path.is_file():
            result.errors.append(f"[Module 12/setup] Rules file not found: {rules_path}")
            return []

        try:
            cfg = load_firestore_config(ctx.firestore_config_path)
        except (FirestoreSafetyError, FirestoreConfigError) as exc:
            result.errors.append(f"[Module 12/setup] {exc}")
            return []

        rules_text = rules_path.read_text(encoding="utf-8")
        loaded, err_msg = await load_rules_into_emulator(client, cfg, rules_text, rules_path.name)
        if not loaded:
            result.errors.append(
                f"[Module 12/setup] Failed to load rules into emulator at {cfg.rules_endpoint}: {err_msg}"
            )
            return []

        findings, executed, untested = await run_matrix(
            client, cfg, result, cleanup_callbacks=ctx.cleanup_callbacks, phase="baseline"
        )
        if executed == 0 or untested > 0:
            result.errors.append(
                f"[Module 12/untested] Executed={executed}, untested={untested} collection(s)."
            )
            return findings

        # Generate targeted rule snippet for failing collections into a NEW file and re-run ALL checks to verify
        if findings:
            failing_cols = {str(f.metadata.get("collection", "")) for f in findings if f.metadata.get("collection")}
            fix_text = generate_minimal_fix_rules(cfg, failing_collections=failing_cols or None)
            fix_path = resolve_fix_output_path(rules_path, ctx.firestore_fix_out)
            fix_path.parent.mkdir(parents=True, exist_ok=True)
            fix_path.write_text(fix_text, encoding="utf-8")

            fix_status = "unverified"
            verify_detail = ""
            try:
                ok, load_err = await load_rules_into_emulator(client, cfg, fix_text, fix_path.name)
                if not ok:
                    verify_detail = f"Failed to load suggested fix snippet: {load_err}"
                else:
                    fix_findings, fix_exec, fix_untested = await run_matrix(
                        client, cfg, result, cleanup_callbacks=ctx.cleanup_callbacks, phase="fix_verification"
                    )
                    if fix_exec > 0 and fix_untested == 0 and len(fix_findings) == 0:
                        fix_status = "verified"
                        verify_detail = (
                            f"All {fix_exec} checks passed against snippet {fix_path} "
                            "(attacks blocked, owner access preserved). Merge only the failing match blocks; "
                            "do not replace your full firestore.rules wholesale."
                        )
                    else:
                        verify_detail = (
                            f"Suggested fix snippet did not pass full re-verification: "
                            f"remaining_findings={len(fix_findings)}, executed={fix_exec}, untested={fix_untested}."
                        )
            finally:
                # Always restore the original rules file inside the emulator
                await load_rules_into_emulator(client, cfg, rules_text, rules_path.name)

            for f in findings:
                f.metadata["suggested_fix_file"] = str(fix_path)
                f.metadata["fix_status"] = fix_status
                f.metadata["fix_scope"] = "failing_collections_snippet"

            findings.append(
                make_finding(
                    check_id="M12-FS-FIX-SUMMARY",
                    title=f"Suggested Firestore rule snippet ({fix_status}): {fix_path.name}",
                    module=self.module,
                    target=str(fix_path),
                    standard_key="idor_bola",
                    confidence="confirmed" if fix_status == "verified" else "potential",
                    description=verify_detail,
                    evidence=f"fix_status={fix_status} scope=failing_collections_snippet output={fix_path}",
                    remediation=(
                        "Manually merge only the failing match blocks into your existing firestore.rules "
                        "to avoid dropping other collections, helpers, or validations. Your original file was not overwritten."
                    ),
                    severity_override="INFO",
                    cvss_override=0.0,
                    metadata={
                        "fix_status": fix_status,
                        "fix_scope": "failing_collections_snippet",
                        "suggested_fix_file": str(fix_path),
                    },
                )
            )

        return findings
