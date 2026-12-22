"""naabu (ProjectDiscovery): fast port discovery.

The wide half of wide-then-deep. A connect scan of the top ports on the target
plus hosts discovered earlier (resolved subdomains) tells nmap which hosts are
actually alive, so the slow service-detection pass runs on those instead of the
whole range. It also feeds the web/TLS plugins directly when nmap is not
selected.

Uses -s connect (no raw-socket privilege needed, works on Windows) and -Pn
(ICMP-filtered internal ranges still get scanned, same reasoning as nmap -Pn).
"""
from __future__ import annotations
import json
from collections import OrderedDict

from .base import AssetData, Plugin, PluginContext, PluginResult, ServiceData
from .targets import discovered_hosts

PROFILE_TOP_PORTS = {"discovery": "100", "standard": "1000", "extended": "1000"}


class NaabuPlugin(Plugin):
    name = "naabu"
    binary = "naabu"
    description = "Fast port discovery"
    version_marker = "projectdiscovery"

    async def run(self, ctx: PluginContext) -> PluginResult:
        result = PluginResult()
        hosts = [ctx.target, *discovered_hosts(ctx)]
        top_ports = PROFILE_TOP_PORTS.get(ctx.profile, "1000")
        cmd = ["naabu", "-host", ",".join(hosts), "-top-ports", top_ports,
               "-s", "connect", "-Pn", "-j", "-silent", "-nc",
               "-c", "25", "-rate", "1000"]
        ctx.log(f"naabu: scanning {len(hosts)} host(s), top {top_ports} ports")
        rc, out, err = await self._exec(*cmd, timeout=3600)
        if rc != 0 and not out:
            ctx.log(f"naabu: no output (rc={rc})")
            return result

        services: "OrderedDict[str, list[ServiceData]]" = OrderedDict()
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            ip = str(data.get("ip") or data.get("host") or "").strip()
            port = data.get("port")
            if not ip or not isinstance(port, int):
                continue
            ports = services.setdefault(ip, [])
            if all(s.port != port for s in ports):
                ports.append(ServiceData(
                    port=port, protocol=str(data.get("protocol") or "tcp"),
                ))

        for ip, ports in services.items():
            result.assets.append(AssetData(ip=ip, services=ports))
        total = sum(len(v) for v in services.values())
        ctx.log(f"naabu: {len(result.assets)} host(s) with open ports, {total} port(s)")
        return result
