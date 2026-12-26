"""Guard the local Vite proxy contract used by the operator dashboard."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "frontend"
BACKEND_ROUTE_PREFIXES = (
    "api",
    "ai",
    "tasks",
    "dashboard",
    "orchestrator",
    "investigations",
    "integrations",
    "health",
    "ready",
    "openapi\\.json",
)


def test_vite_proxy_covers_every_api_prefix_used_by_frontend():
    vite_config = (FRONTEND / "vite.config.ts").read_text(encoding="utf-8")
    proxy_prefixes = set(
        re.findall(
            r'^\s*"(/[^"]+)"\s*:\s*"http://127\.0\.0\.1:8000"',
            vite_config,
            flags=re.MULTILINE,
        )
    )
    assert "/investigations" in proxy_prefixes

    pattern = re.compile(
        r'["`](/(?:' + "|".join(BACKEND_ROUTE_PREFIXES) + r')(?=[/?"`]))'
    )
    used_prefixes = set()
    for source_name in ("App.tsx", "Research.tsx"):
        source = (FRONTEND / "src" / source_name).read_text(encoding="utf-8")
        used_prefixes.update(pattern.findall(source))

    assert used_prefixes, "expected frontend API paths to be found"
    missing = sorted(
        prefix
        for prefix in used_prefixes
        if prefix not in proxy_prefixes
        and not any(prefix.startswith(proxied + "/") for proxied in proxy_prefixes)
    )
    assert not missing, f"frontend API prefixes missing from Vite proxy: {missing}"
