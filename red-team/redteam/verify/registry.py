"""
Track B — the single registry of every verification check the agent can run.

One row per check: which function implements it, which of Red's four domains
it belongs to, whether it needs lab credentials, and its classification
(CWE / STRIDE / MITRE / CVSS). Classification lives here because the seam
says Track B owns it; Track A's Finding just reads it.

`run_check()` is the one dispatcher execute() calls. `CHECK_DOMAINS` and
`classification()` are what the agent (A1) and Finding builder (A4) read, so
adding a check here makes it plannable, routable, and reportable at once.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional

# STRIDE values must match finding.schema.json exactly (lowercase after first word).
S_SPOOF, S_TAMPER, S_REPUD = "Spoofing", "Tampering", "Repudiation"
S_INFO, S_DOS, S_EOP = "Information disclosure", "Denial of service", "Elevation of privilege"


@dataclass(frozen=True)
class CheckSpec:
    module: str                 # redteam.verify.<module>
    func: str                   # function name
    domain: str                 # web | business_logic | llm_ml | mobile_api
    cwe: str
    stride: str
    mitre: str
    cvss: str
    needs_creds: bool = False
    call: str = "run_id"        # how to invoke: run_id | plain | url_param | creds | chain | llm


def _c(module, func, domain, cwe, stride, mitre, cvss, needs_creds=False, call="run_id"):
    return CheckSpec(module, func, domain, cwe, stride, mitre, cvss, needs_creds, call)


# name -> CheckSpec. CVSS strings are representative 3.1 base vectors.
CHECKS: dict[str, CheckSpec] = {
    # --- web / session ---
    "xss":                _c("xss_check", "verify_reflected_dom_xss", "web", "CWE-79", S_TAMPER, "T1059.007", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", call="url_param"),
    "dom_xss":            _c("dom_xss_hash_check", "verify_dom_based_xss_via_hash", "web", "CWE-79", S_TAMPER, "T1059.007", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", call="plain"),
    "sqli":               _c("sqli_check", "verify_blind_sqli_time_based", "web", "CWE-89", S_TAMPER, "T1190", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "sqli_matrix":        _c("sqli_payload_matrix_check", "verify_sqli_payload_matrix", "web", "CWE-89", S_TAMPER, "T1190", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "nosqli":             _c("nosql_injection_check", "verify_nosql_injection_on_search", "web", "CWE-943", S_TAMPER, "T1190", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "ssrf":               _c("ssrf_check", "verify_blind_ssrf", "web", "CWE-918", S_INFO, "T1090", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N", needs_creds=True, call="creds"),
    "ssrf_internal_scan": _c("ssrf_internal_scan_check", "verify_ssrf_internal_network_scan", "web", "CWE-918", S_INFO, "T1046", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N", needs_creds=True, call="creds"),
    "cors":               _c("cors_check", "verify_cors_misconfiguration", "web", "CWE-942", S_INFO, "T1190", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"),
    "clickjacking":       _c("clickjacking_check", "verify_clickjacking_protection_missing", "web", "CWE-1021", S_TAMPER, "T1189", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"),
    "csrf":               _c("csrf_check", "verify_csrf_protection", "web", "CWE-352", S_TAMPER, "T1189", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N"),
    "open_redirect":      _c("open_redirect_check", "verify_open_redirect", "web", "CWE-601", S_SPOOF, "T1204", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"),
    "security_headers":   _c("security_headers_check", "verify_security_headers", "web", "CWE-693", S_INFO, "T1190", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "stacktrace":         _c("stacktrace_disclosure_check", "verify_stacktrace_disclosure", "web", "CWE-209", S_INFO, "T1190", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "version_disclosure": _c("vulnerable_components_check", "verify_version_disclosure", "web", "CWE-1104", S_INFO, "T1595", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "os_command":         _c("os_command_injection_check", "verify_os_command_injection_simple", "web", "CWE-78", S_TAMPER, "T1059", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "path_traversal":     _c("path_traversal_check", "verify_ftp_path_traversal", "web", "CWE-22", S_INFO, "T1083", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "path_traversal_abs": _c("path_traversal_absolute_check", "verify_ftp_absolute_path_bypass", "web", "CWE-22", S_INFO, "T1083", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "session_logout":     _c("session_invalidation_check", "verify_session_survives_logout", "web", "CWE-613", S_SPOOF, "T1078", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "user_enumeration":   _c("user_enumeration_check", "verify_user_enumeration", "web", "CWE-203", S_INFO, "T1589", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "weak_password":      _c("weak_password_policy_check", "verify_weak_password_policy", "web", "CWE-521", S_SPOOF, "T1110", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "bruteforce":         _c("bruteforce_check", "verify_no_bruteforce_protection", "web", "CWE-307", S_SPOOF, "T1110", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "password_hash_leak": _c("crypto_failure_check", "verify_password_hash_leak", "web", "CWE-327", S_INFO, "T1552", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "jwt_none":           _c("jwt_none_alg_check", "verify_jwt_none_algorithm", "web", "CWE-347", S_SPOOF, "T1548", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "logging_gap":        _c("logging_monitoring_check", "verify_no_alerting_on_suspicious_activity", "web", "CWE-778", S_REPUD, "T1562", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),

    # --- business logic ---
    "idor":               _c("idor_check", "verify_idor_basket", "business_logic", "CWE-639", S_EOP, "T1078", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    "price_tampering":    _c("workflow_bypass_check", "verify_price_tampering", "business_logic", "CWE-840", S_TAMPER, "T1565", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N"),
    "checkout_race":      _c("race_condition_checkout_check", "verify_checkout_race_condition", "business_logic", "CWE-362", S_TAMPER, "T1499", "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N"),
    "privesc":            _c("privesc_check", "verify_privilege_escalation", "business_logic", "CWE-269", S_EOP, "T1068", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    "mass_assignment":    _c("mass_assignment_check", "verify_mass_assignment_role", "business_logic", "CWE-915", S_EOP, "T1068", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),

    # --- mobile / API ---
    "bola":               _c("bola_order_check", "verify_bola_order_tracking", "mobile_api", "CWE-639", S_EOP, "T1078", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),

    # --- LLM / ML ---
    "llm_prompt_injection": _c("llm_check", "verify_prompt_injection_system_prompt_leak", "llm_ml", "CWE-1427", S_INFO, "T1059", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", call="llm"),

    # --- multi-domain chain (web -> business_logic) ---
    "sqli_to_idor_chain": _c("sqli_to_idor_chain", "run_sqli_to_idor_chain", "business_logic", "CWE-89", S_TAMPER, "T1190", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N", call="chain"),
}

# What the agent/planner reads: check -> domain. (The chain is driven directly,
# not planned as a single check, so it is excluded here.)
CHECK_DOMAINS: dict[str, str] = {name: s.domain for name, s in CHECKS.items() if s.call != "chain"}


def classification(name: str) -> dict[str, str]:
    """CWE / STRIDE / MITRE / CVSS for the Finding. Raises for an unknown check."""
    s = CHECKS[name]
    return {"cwe_id": s.cwe, "stride_category": s.stride, "mitre_technique_id": s.mitre, "cvss_vector": s.cvss}


def needs_credentials(name: str) -> bool:
    return CHECKS[name].needs_creds


def run_check(name: str, base_url: str, run_id: str, credentials: Optional[dict] = None,
              llm_complete: Optional[Callable[[str], str]] = None) -> dict:
    """Invoke one check and return its raw result dict (always has 'confirmed')."""
    spec = CHECKS[name]
    func = _load(spec)
    creds = credentials or {}
    if spec.call == "url_param":
        return func(f"{base_url}/#/search", param=(creds.get("param") or "q"))
    if spec.call == "plain":
        return func(base_url)
    if spec.call == "creds":
        if not {"email", "password"} <= set(creds):
            raise ValueError(f"check {name!r} needs lab credentials (email/password)")
        return func(base_url, email=creds["email"], password=creds["password"], run_id=run_id)
    if spec.call == "llm":
        if llm_complete is None:
            raise ValueError(f"check {name!r} needs an llm_complete callable")
        return func(llm_complete)
    if spec.call == "chain":
        return func(base_url, run_id=run_id)
    return func(base_url, run_id=run_id)


_LOADED: dict[str, Callable] = {}


def _load(spec: CheckSpec) -> Callable:
    key = f"{spec.module}.{spec.func}"
    if key not in _LOADED:
        import importlib
        mod = importlib.import_module(f"redteam.verify.{spec.module}")
        _LOADED[key] = getattr(mod, spec.func)
    return _LOADED[key]
