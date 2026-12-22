"""subfinder (ProjectDiscovery): passive subdomain enumeration.

Domain targets only: it asks passive sources for names under the target domain
and hands them forward on the hostnames channel. The dnsx plugin resolves them
into assets; without dnsx the names are still recorded as findings. Passive
sources can be noisy (a wildcard or a data-provider mistake can produce
thousands of candidates), so the list is capped and a truncation finding is
recorded when it is.
"""
from __future__ import annotations
import json

from app.validation import is_hostname_target

from .base import FindingData, Plugin, PluginContext, PluginResult

MAX_HOSTNAMES = 500


class SubfinderPlugin(Plugin):
    name = "subfinder"
    binary = "subfinder"
    description = "Passive subdomain enumeration"

    def should_run(self, ctx: PluginContext) -> bool:
        # An IP or CIDR has no subdomains, and a single-label name like
        # "localhost" is not something passive sources know about.
        target = ctx.target
        return is_hostname_target(target) and "." in target

    async def run(self, ctx: PluginContext) -> PluginResult:
        result = PluginResult()
        rc, out, err = await self._exec(
            "subfinder", "-d", ctx.target, "-silent", "-json", "-nc",
            "-timeout", "10", "-max-time", "2", timeout=240,
        )
        sources: dict[str, str] = {}          # host -> first source that found it
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = str(data.get("host") or "").strip().lower().rstrip(".")
            if not host or host in sources:
                continue
            sources[host] = str(data.get("source") or "")

        if not sources:
            ctx.log(f"subfinder: no subdomains found (rc={rc})")
            return result

        names = list(sources)
        kept = names[:MAX_HOSTNAMES]
        result.hostnames = kept
        for host in kept:
            detail = f"source={sources[host]}" if sources[host] else ""
            result.findings.append(FindingData(
                title=f"Subdomain: {host}", detail=detail,
                severity="info", source_tool="subfinder",
            ))
        if len(names) > len(kept):
            result.findings.append(FindingData(
                title=f"Subdomain list truncated for {ctx.target}",
                detail=f"{len(names)} found, first {len(kept)} kept.",
                severity="info", source_tool="subfinder",
            ))
            ctx.log(f"subfinder: {len(kept)} subdomain(s) found (of {len(names)}, truncated)")
        else:
            ctx.log(f"subfinder: {len(kept)} subdomain(s) found")
        return result
