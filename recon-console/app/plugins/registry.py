"""Registry: the single place that knows every plugin.

Powers the Tool Management screen (availability) and decides which plugins a
given scan runs. To add a tool, import it and add it to PLUGINS.
"""
from __future__ import annotations

from .base import Plugin
from .subfinder_plugin import SubfinderPlugin
from .dnsx_plugin import DnsxPlugin
from .naabu_plugin import NaabuPlugin
from .nmap_plugin import NmapPlugin
from .httpx_plugin import HttpxPlugin
from .wafw00f_plugin import Wafw00fPlugin
from .tlsx_plugin import TlsxPlugin
from .testssl_plugin import TestsslPlugin
from .katana_plugin import KatanaPlugin
from .nuclei_plugin import NucleiPlugin

PLUGINS: list[Plugin] = [
    SubfinderPlugin(),
    DnsxPlugin(),
    NaabuPlugin(),
    NmapPlugin(),
    HttpxPlugin(),
    Wafw00fPlugin(),
    TlsxPlugin(),
    TestsslPlugin(),
    KatanaPlugin(),
    NucleiPlugin(),
]

BY_NAME = {p.name: p for p in PLUGINS}

# Which plugins each full-assessment profile runs. Discovery leads so later
# plugins have hosts and services to dispatch on: subfinder finds hostnames,
# dnsx resolves them, naabu finds live hosts/ports, then nmap does the deep
# service-detection pass and the enrichment plugins (web, TLS, crawl) follow.
PROFILE_PIPELINE = {
    "discovery": ["subfinder", "dnsx", "naabu", "nmap"],
    "standard":  ["subfinder", "dnsx", "naabu", "nmap", "httpx", "wafw00f",
                  "tlsx", "testssl.sh", "katana", "nuclei"],
    "extended":  ["subfinder", "dnsx", "naabu", "nmap", "httpx", "wafw00f",
                  "tlsx", "testssl.sh", "katana", "nuclei"],
}


def catalog() -> list[dict]:
    """Tool Management view: every plugin and whether its binary is present."""
    return [
        {
            "name": p.name,
            "description": p.description,
            "binary": p.binary,
            "available": p.is_available(),
        }
        for p in PLUGINS
    ]


def select(scan_mode: str, profile: str, modules: list[str]) -> list[Plugin]:
    """Resolve a scan request to an ordered list of plugin instances."""
    if scan_mode == "full":
        names = PROFILE_PIPELINE.get(profile, PROFILE_PIPELINE["standard"])
    else:  # single | custom -> whatever the user ticked
        names = modules
    # Preserve catalog order (nmap first) regardless of selection order.
    ordered = [p.name for p in PLUGINS]
    chosen = [n for n in ordered if n in set(names)]
    return [BY_NAME[n] for n in chosen if n in BY_NAME]
