"""Shared web-service heuristics.

httpx, wafw00f and katana all dispatch on "is this a web port?". Keeping the
port/name sets, the endpoint-list builder and URL host extraction in one place
means a new web port is added once, not per plugin.
"""
from __future__ import annotations

from .base import PluginContext

WEB_PORTS = {80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9090}
WEB_NAMES = {"http", "https", "http-alt", "http-proxy"}


def web_endpoints(ctx: PluginContext) -> list[str]:
    """scheme://host:port for every discovered web service, deduped.

    Several discovery plugins can report the same service (naabu finds the
    port, nmap then adds it again with a banner), so the same endpoint must
    not reach the web tools twice.
    """
    urls, seen = [], set()
    for asset in ctx.assets:
        host = f"[{asset.ip}]" if ":" in asset.ip else asset.ip
        for s in asset.services:
            if s.port in WEB_PORTS or s.name in WEB_NAMES:
                scheme = "https" if s.port in (443, 8443) or "https" in s.name else "http"
                url = f"{scheme}://{host}:{s.port}"
                if url not in seen:
                    seen.add(url)
                    urls.append(url)
    return urls


def host_of(url: str) -> str:
    """Pull the bare host out of scheme://host:port so a finding keys to an
    Asset.ip (which is how the per-host view groups it)."""
    rest = url.split("://", 1)[-1]
    host = rest.split("/", 1)[0]
    if host.startswith("[") and "]" in host:        # [ipv6]:port
        return host[1:host.index("]")]
    return host.rsplit(":", 1)[0] if ":" in host else host
