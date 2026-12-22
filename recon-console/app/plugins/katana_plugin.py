"""katana (ProjectDiscovery): crawl live web endpoints.

Runs only when there is a web endpoint to crawl. Bounded depth (2) and crawl
duration (30s) so it cannot run away on a large web app, and similar-looking
URLs (/items/1, /items/2) are filtered. Each unique URL becomes an info finding
keyed to its host so it sits next to that host's services.
"""
from __future__ import annotations
import json
import os

from .base import FindingData, Plugin, PluginContext, PluginResult
from .web import host_of, web_endpoints

MAX_FINDINGS = 200


class KatanaPlugin(Plugin):
    name = "katana"
    binary = "katana"
    description = "Web endpoint crawling"
    version_marker = "projectdiscovery"

    def should_run(self, ctx: PluginContext) -> bool:
        return bool(web_endpoints(ctx))

    async def run(self, ctx: PluginContext) -> PluginResult:
        result = PluginResult()
        endpoints = web_endpoints(ctx)
        list_path = os.path.join(ctx.workdir, "katana_targets.txt")
        with open(list_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(endpoints) + "\n")

        ctx.log(f"katana: crawling {len(endpoints)} web endpoint(s)")
        rc, out, err = await self._exec(
            "katana", "-u", list_path, "-j", "-silent", "-nc",
            "-d", "2", "-ct", "30s", "-c", "10", "-timeout", "5",
            "-fsu", "-jc", "-or", "-ob", timeout=180,
        )

        found: dict[str, tuple[str, object, str]] = {}
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            req = data.get("request") or {}
            endpoint = str(req.get("endpoint") or "").strip()
            if not endpoint or endpoint in found:
                continue
            resp = data.get("response") or {}
            found[endpoint] = (
                str(req.get("method") or "GET"),
                resp.get("status_code", ""),
                str(req.get("source") or ""),
            )

        items = list(found.items())
        for endpoint, (method, status, source) in items[:MAX_FINDINGS]:
            detail = f"status={status} method={method}"
            if source:
                detail += f" source={source}"
            result.findings.append(FindingData(
                title=f"Endpoint: {endpoint}", detail=detail[:500],
                severity="info", source_tool="katana",
                asset_ip=host_of(endpoint),
            ))
        if len(items) > MAX_FINDINGS:
            result.findings.append(FindingData(
                title=f"Endpoint list truncated ({len(items)} found)",
                detail=f"first {MAX_FINDINGS} endpoints kept",
                severity="info", source_tool="katana",
            ))
        ctx.log(f"katana: {len(items)} URL(s) discovered")
        return result
