"""Shared TLS-service heuristics.

tlsx and testssl.sh both dispatch on "does this service speak TLS?". One port /
name set keeps the two plugins in agreement about what counts.
"""
from __future__ import annotations

from .base import PluginContext

TLS_PORTS = {443, 8443, 993, 995, 465, 990, 636, 989}
TLS_NAMES = {"https", "ssl", "tls", "imaps", "pop3s", "smtps", "ldaps"}


def tls_targets(ctx: PluginContext) -> list[tuple[str, int]]:
    """(ip, port) for every discovered TLS-looking service, deduped."""
    targets, seen = [], set()
    for asset in ctx.assets:
        for s in asset.services:
            if s.port in TLS_PORTS or s.name in TLS_NAMES:
                key = (asset.ip, s.port)
                if key not in seen:
                    seen.add(key)
                    targets.append(key)
    return targets
