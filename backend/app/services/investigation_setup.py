"""Server-side capability catalog and scope preflight for New Investigation.

This module reports configuration and capability state. It never performs
network access, never widens the authorized scope, and never replaces the
Policy Gate: the existing agent and active-testing policy checks remain the
final authority for every target.
"""

import os
from typing import Any, get_args

from app.active_testing.modules import list_modules
from app.active_testing.policy import active_testing_enabled, dns_pinning_enabled
from app.agents.registry import registry
from app.ai.config import load_provider_configs
from app.core.scope import configured_scope_domains, normalize_domain
from app.executors.registry import executor_registry
from app.models.plan import PlanAction
from app.services.browser_research import browser_automation_enabled


GENERAL_AGENT_IDS = (
    "nito-asset-inventory-001",
    "nito-web-application-audit-001",
    "nito-report-generation-001",
)

GENERAL_PLAN_STEPS: list[dict[str, Any]] = [
    {
        "id": "asset_inventory",
        "title": "Collect passive DNS inventory",
        "action": "asset_inventory",
        "depends_on": [],
        "input_defaults": {},
    },
    {
        "id": "web_application_audit",
        "title": "Review web application response security",
        "action": "web_application_audit",
        "depends_on": [],
        "input_defaults": {},
    },
    {
        "id": "report",
        "title": "Generate security assessment report",
        "action": "report_generation",
        "depends_on": ["asset_inventory", "web_application_audit"],
        "input_defaults": {"findings": []},
    },
]

ACTIVE_TESTING_WORKFLOW_REASON = (
    "Available only through the existing Active Testing approval workflow; "
    "this workflow does not start active tests."
)


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _parse_target(value: str) -> str:
    """Normalize a New Investigation target (domain or HTTPS origin)."""
    target = value.strip()
    if not target:
        raise ValueError("A target domain is required")
    if "://" not in target:
        target = f"https://{target}"
    from urllib.parse import urlsplit

    parts = urlsplit(target)
    if parts.scheme.lower() != "https":
        raise ValueError("Only HTTPS targets are supported by this workflow")
    if parts.username or parts.password:
        raise ValueError("URL credentials are not accepted")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("Target contains an invalid port") from exc
    if port not in (None, 443):
        raise ValueError("Only the standard HTTPS port (443) is supported")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError(
            "Target must be a domain or HTTPS origin without a path or query"
        )
    return normalize_domain(parts.hostname or "")


def preflight_scope(target: str) -> dict[str, Any]:
    """Return a non-authoritative preflight result for one target.

    The result is advisory for the form. It reads the same server-side
    allowlist used by every agent, performs no network access, and persists
    nothing. The existing Policy Gate still decides at execution time.
    """
    try:
        domain = _parse_target(target)
    except ValueError as exc:
        return {
            "in_scope": False,
            "normalized_domain": None,
            "reason": str(exc)[:300],
            "policy_authority": "server_configuration",
        }

    try:
        allowed = configured_scope_domains()
    except ValueError:
        return {
            "in_scope": False,
            "normalized_domain": domain,
            "reason": (
                "Server-side security scope is not configured. Set "
                "NITO_SECURITY_ALLOWED_DOMAINS on the backend."
            )[:300],
            "policy_authority": "server_configuration",
        }

    if domain not in allowed:
        return {
            "in_scope": False,
            "normalized_domain": domain,
            "reason": "Target is outside the server-configured authorized scope.",
            "policy_authority": "server_configuration",
        }

    return {
        "in_scope": True,
        "normalized_domain": domain,
        "reason": "Target is inside the server-configured authorized scope.",
        "policy_authority": "server_configuration",
    }


def _scope_state() -> tuple[bool, int]:
    try:
        return True, len(configured_scope_domains())
    except ValueError:
        return False, 0


def _ai_providers() -> list[dict[str, Any]]:
    try:
        configs = load_provider_configs()
    except Exception:
        return []
    return [
        {
            "name": name,
            "kind": config.kind,
            "model": config.model,
            "enabled": config.enabled,
        }
        for name, config in configs.items()
    ]


def _module_map() -> dict[str, dict[str, Any]]:
    modules: dict[str, dict[str, Any]] = {}
    for item in list_modules():
        module_id = item.get("module_id")
        if isinstance(module_id, str) and module_id:
            modules[module_id] = item
    return modules


def _general_unavailable_reason(actions: set[str]) -> str:
    required_actions = (
        "asset_inventory",
        "web_application_audit",
        "report_generation",
    )
    if any(action not in actions for action in required_actions):
        return "Required plan actions are not available on this backend."
    if any(registry.get(agent_id) is None for agent_id in GENERAL_AGENT_IDS):
        return "Required agents are not registered on this backend."
    if any(
        executor_registry.get(agent_id) is None for agent_id in GENERAL_AGENT_IDS
    ):
        return "Required agent executors are not registered on this backend."
    return ""


def _module_triggers(
    modules: dict[str, dict[str, Any]], module_id: str
) -> list[str]:
    return [f"active_testing:{module_id}"] if module_id in modules else []


def _module_backed_type(
    *,
    type_id: str,
    title: str,
    summary: str,
    module_id: str,
    modules: dict[str, dict[str, Any]],
    status: str = "active_non_destructive",
) -> dict[str, Any]:
    present = module_id in modules
    reason = (
        ACTIVE_TESTING_WORKFLOW_REASON
        if present
        else "This active testing module is not available on this backend."
    )
    return {
        "id": type_id,
        "title": title,
        "status": status if present else "planned",
        "summary": summary,
        "triggers": _module_triggers(modules, module_id),
        "runnable": False,
        "requires_active_testing": present,
        "reason": reason,
        "plan_steps": [],
    }


def _investigation_types(
    modules: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    actions = set(get_args(PlanAction))
    general_reason = _general_unavailable_reason(actions)
    general = {
        "id": "general_web_security",
        "title": "General Web Security Assessment",
        "status": "active_non_destructive",
        "summary": (
            "Passive DNS inventory, one read-only HTTPS response review "
            "(security headers, CSP/HSTS, CORS, cookie attributes, technology "
            "headers), and a deterministic report from collected evidence."
        ),
        "triggers": list(GENERAL_AGENT_IDS),
        "runnable": not general_reason,
        "requires_active_testing": False,
        "reason": general_reason,
        "plan_steps": GENERAL_PLAN_STEPS,
    }

    types: list[dict[str, Any]] = [
        general,
        _module_backed_type(
            type_id="xss",
            title="XSS",
            summary=(
                "Benign fixed canary reflection check only; no script payload, "
                "DOM, or stored XSS testing."
            ),
            module_id="reflected_xss_indicator",
            modules=modules,
        ),
        {
            "id": "sql_injection",
            "title": "SQL Injection",
            "status": "planned",
            "summary": (
                "Active SQL injection is not implemented. Only SQL error text "
                "can appear through passive content rules."
            ),
            "triggers": [],
            "runnable": False,
            "requires_active_testing": False,
            "reason": (
                "Active SQL injection is not implemented. Passive content rules "
                "may flag SQL error signatures."
            ),
            "plan_steps": [],
        },
        _module_backed_type(
            type_id="authentication_authorization",
            title="Authentication and Authorization",
            summary=(
                "One read-only GET/HEAD observation of 401/403 or "
                "WWW-Authenticate; no credential or authorization-bypass testing."
            ),
            module_id="authz_observation",
            modules=modules,
        ),
        _module_backed_type(
            type_id="api_security",
            title="API Security",
            summary=(
                "JSON response header check (X-Content-Type-Options, "
                "Cache-Control) via one read-only GET/HEAD."
            ),
            module_id="api_security_configuration",
            modules=modules,
        ),
        _module_backed_type(
            type_id="csrf",
            title="CSRF",
            summary=(
                "Configuration-only check for POST forms without a visible "
                "anti-CSRF token in stored HTML; no form submission. Active "
                "CSRF is not implemented."
            ),
            module_id="csrf_configuration",
            modules=modules,
            status="passive_only",
        ),
        _module_backed_type(
            type_id="cors",
            title="CORS",
            summary=(
                "Passive CORS header rules (wildcard, null, reflected, "
                "credentialed) and one read-only CORS configuration check."
            ),
            module_id="cors_misconfiguration",
            modules=modules,
        ),
        {
            "id": "security_headers",
            "title": "Security Headers",
            "status": (
                "active_non_destructive"
                if registry.get("nito-web-security-headers-001") is not None
                else "planned"
            ),
            "summary": (
                "Dedicated read-only HTTPS header review and passive header "
                "rules."
            ),
            "triggers": [
                "nito-web-security-headers-001",
                *_module_triggers(modules, "security_headers"),
            ],
            "runnable": False,
            "requires_active_testing": False,
            "reason": (
                "Not enabled in this workflow. The General Web Security "
                "Assessment performs the read-only HTTPS header review, and the "
                "existing Plans workspace and agent API remain available."
            ),
            "plan_steps": [],
        },
        _module_backed_type(
            type_id="cookie_security",
            title="Cookie Security",
            summary=(
                "Set-Cookie attribute review (HttpOnly, Secure, SameSite) with "
                "cookie values never stored."
            ),
            module_id="cookie_security",
            modules=modules,
        ),
        _module_backed_type(
            type_id="information_disclosure",
            title="Information Disclosure",
            summary=(
                "Passive secret/debug/version rules and one read-only "
                "information disclosure check on stored response metadata."
            ),
            module_id="information_disclosure",
            modules=modules,
        ),
        _module_backed_type(
            type_id="open_redirect",
            title="Open Redirect",
            summary=(
                "Fixed benign canary URL check, at most two GET requests, "
                "redirects not followed."
            ),
            module_id="open_redirect",
            modules=modules,
        ),
        _module_backed_type(
            type_id="tls_configuration",
            title="TLS Configuration",
            summary=(
                "Passive TLS snapshot rules and HSTS policy check; no TLS "
                "handshake or cipher scan."
            ),
            module_id="tls_configuration",
            modules=modules,
        ),
        {
            "id": "configuration_security",
            "title": "Configuration Security",
            "status": "passive_only",
            "summary": (
                "Static review of an operator-supplied configuration snapshot; "
                "no network access."
            ),
            "triggers": ["nito-configuration-audit-001"],
            "runnable": False,
            "requires_active_testing": False,
            "reason": (
                "Requires an operator-supplied configuration snapshot form and "
                "is not part of this workflow. The existing agent API remains "
                "available."
            ),
            "plan_steps": [],
        },
    ]
    return types


def _options(
    *,
    providers: list[dict[str, Any]],
    reporting_enabled: bool,
    browser_enabled: bool,
) -> list[dict[str, Any]]:
    any_provider = any(bool(item.get("enabled")) for item in providers)

    browser_reason = (
        "Disabled by server configuration "
        "(NITO_BROWSER_AUTOMATION_ENABLED is not enabled)."
        if not browser_enabled
        else (
            "Available on the server. This workflow does not start browser "
            "crawls; use the Research workspace."
        )
    )
    if not any_provider:
        ai_analysis_reason = "No AI provider is configured."
    else:
        ai_analysis_reason = (
            "Advisory only and not part of this workflow. AI output never "
            "becomes a verified finding."
        )

    if not reporting_enabled:
        ai_report_reason = (
            "Disabled by server configuration "
            "(NITO_AI_REPORTING_ENABLED is not enabled)."
        )
    elif not any_provider:
        ai_report_reason = "No AI provider is configured."
    else:
        ai_report_reason = (
            "Not enabled by this workflow; the deterministic report is used."
        )

    return [
        {
            "id": "passive_analysis",
            "title": "Passive analysis",
            "available": True,
            "used_in_workflow": True,
            "reason": "",
        },
        {
            "id": "browser_research",
            "title": "Browser-based research",
            "available": browser_enabled,
            "used_in_workflow": False,
            "reason": browser_reason,
        },
        {
            "id": "evidence_collection",
            "title": "Evidence collection",
            "available": True,
            "used_in_workflow": True,
            "reason": "",
        },
        {
            "id": "ai_assisted_analysis",
            "title": "AI-assisted analysis",
            "available": any_provider,
            "used_in_workflow": False,
            "reason": ai_analysis_reason,
        },
        {
            "id": "ai_assisted_report",
            "title": "AI-assisted report generation",
            "available": reporting_enabled and any_provider,
            "used_in_workflow": False,
            "reason": ai_report_reason,
        },
    ]


def build_capabilities() -> dict[str, Any]:
    """Build the dynamic capability report for the New Investigation UI."""
    scope_configured, domain_count = _scope_state()
    modules = _module_map()
    providers = _ai_providers()
    reporting_enabled = _flag("NITO_AI_REPORTING_ENABLED")
    cloud_enabled = _flag("NITO_AI_CLOUD_ENABLED")
    browser_enabled = browser_automation_enabled()

    return {
        "scope_configured": scope_configured,
        "active_scope_domain_count": domain_count,
        "dns_pinning_enabled": dns_pinning_enabled(),
        "browser_automation_enabled": browser_enabled,
        "active_testing_enabled": active_testing_enabled(),
        "active_testing_modules": [
            {
                "module_id": module_id,
                "title": str(module.get("title") or module_id),
            }
            for module_id, module in modules.items()
        ],
        "ai_cloud_enabled": cloud_enabled,
        "ai_reporting_enabled": reporting_enabled,
        "ai_providers": providers,
        "investigation_types": _investigation_types(modules),
        "options": _options(
            providers=providers,
            reporting_enabled=reporting_enabled,
            browser_enabled=browser_enabled,
        ),
    }
