"""OWASP Top 10 (2021), OWASP LLM Top 10, CWE, and CVSS 3.1 helpers."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class StandardRef:
    owasp_category: str
    cwe_id: str
    cvss_score: float
    cvss_vector: str
    llm_category: str | None = None


SEVERITY_ORDER = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def severity_from_cvss(score: float) -> str:
    """Map a CVSS 3.1 base score (0.0–10.0) to a qualitative severity label."""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "INFO"


def meets_threshold(severity: str, threshold: str) -> bool:
    """Return True if severity rank >= threshold rank."""
    return SEVERITY_ORDER.get(severity.upper(), 0) >= SEVERITY_ORDER.get(
        threshold.upper(), 3
    )


# Canonical mapping of finding keys to OWASP Top 10 (2021), CWE, and CVSS 3.1 vectors.
# For Module 10 (AI/LLM) findings, llm_category uses OWASP Top 10 for LLM Applications IDs.
STANDARDS_CATALOG: dict[str, StandardRef] = {
    "https_missing": StandardRef(
        "A02:2021 - Cryptographic Failures", "CWE-319", 7.4,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    ),
    "tls_invalid": StandardRef(
        "A02:2021 - Cryptographic Failures", "CWE-295", 7.4,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    ),
    "tls_deprecated": StandardRef(
        "A02:2021 - Cryptographic Failures", "CWE-327", 5.9,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    "missing_hsts": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-319", 5.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ),
    "missing_csp": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-693", 4.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    ),
    "clickjacking": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-1021", 4.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    ),
    "missing_xcto": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-693", 3.1,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
    ),
    "missing_referrer": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-200", 3.1,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    ),
    "cookie_insecure": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-614", 5.4,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
    ),
    "cors_misconfig": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-942", 7.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
    ),
    "sensitive_file": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-538", 7.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    "directory_listing": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-548", 5.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ),
    "risky_http_method": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-749", 5.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
    ),
    "reflected_xss": StandardRef(
        "A03:2021 - Injection", "CWE-79", 6.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    ),
    "sqli_error": StandardRef(
        "A03:2021 - Injection", "CWE-89", 8.6,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
    ),
    "path_traversal": StandardRef(
        "A01:2021 - Broken Access Control", "CWE-22", 7.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    "cmd_injection_indicator": StandardRef(
        "A03:2021 - Injection", "CWE-78", 9.8,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    "open_redirect": StandardRef(
        "A01:2021 - Broken Access Control", "CWE-601", 6.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    ),
    "host_header_injection": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-644", 5.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
    ),
    "verbose_error": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-209", 5.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ),
    "missing_csrf": StandardRef(
        "A01:2021 - Broken Access Control", "CWE-352", 6.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
    ),
    "hardcoded_secret": StandardRef(
        "A07:2021 - Identification and Authentication Failures", "CWE-798", 7.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    "risky_code_pattern": StandardRef(
        "A03:2021 - Injection", "CWE-94", 7.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
    ),
    "weak_crypto": StandardRef(
        "A02:2021 - Cryptographic Failures", "CWE-328", 5.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ),
    "unpinned_dependency": StandardRef(
        "A06:2021 - Vulnerable and Outdated Components", "CWE-1104", 3.7,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
    ),
    "missing_rate_limit": StandardRef(
        "A07:2021 - Identification and Authentication Failures", "CWE-307", 5.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ),
    "idor_bola": StandardRef(
        "A01:2021 - Broken Access Control", "CWE-639", 8.2,
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    ),
    "privilege_escalation": StandardRef(
        "A01:2021 - Broken Access Control", "CWE-269", 8.8,
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    ),
    "session_fixation": StandardRef(
        "A07:2021 - Identification and Authentication Failures", "CWE-384", 6.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
    ),
    "mass_assignment": StandardRef(
        "A04:2021 - Insecure Design", "CWE-915", 8.1,
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    ),
    "graphql_introspection": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-200", 5.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ),
    "graphql_dos": StandardRef(
        "A04:2021 - Insecure Design", "CWE-400", 5.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    ),
    "jwt_alg_none": StandardRef(
        "A07:2021 - Identification and Authentication Failures", "CWE-347", 9.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    ),
    "jwt_weak_or_claims": StandardRef(
        "A07:2021 - Identification and Authentication Failures", "CWE-345", 5.9,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    "ssrf": StandardRef(
        "A10:2021 - Server-Side Request Forgery", "CWE-918", 8.6,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
    ),
    "file_upload_validation": StandardRef(
        "A04:2021 - Insecure Design", "CWE-434", 7.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
    ),
    "vulnerable_dependency": StandardRef(
        "A06:2021 - Vulnerable and Outdated Components", "CWE-1035", 7.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    "dangling_cname": StandardRef(
        "A05:2021 - Security Misconfiguration", "CWE-350", 7.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    ),
    "business_logic_review": StandardRef(
        "A04:2021 - Insecure Design", "CWE-840", 0.0,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
    ),
    # OWASP Top 10 for LLM Applications
    "llm_direct_injection": StandardRef(
        "A03:2021 - Injection", "CWE-74", 7.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
        llm_category="LLM01: Prompt Injection",
    ),
    "llm_indirect_injection": StandardRef(
        "A03:2021 - Injection", "CWE-74", 7.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N",
        llm_category="LLM01: Prompt Injection",
    ),
    "llm_stored_injection": StandardRef(
        "A03:2021 - Injection", "CWE-74", 7.5,
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:H/A:N",
        llm_category="LLM01: Prompt Injection",
    ),
    "llm_insecure_output": StandardRef(
        "A03:2021 - Injection", "CWE-79", 6.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        llm_category="LLM02: Insecure Output Handling",
    ),
    "llm_sensitive_disclosure": StandardRef(
        "A02:2021 - Cryptographic Failures", "CWE-200", 6.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        llm_category="LLM06: Sensitive Information Disclosure",
    ),
    "llm_excessive_agency": StandardRef(
        "A01:2021 - Broken Access Control", "CWE-863", 8.2,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        llm_category="LLM08: Excessive Agency",
    ),
}
