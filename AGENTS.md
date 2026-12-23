# nyx - Recon Console

Web-based orchestrator for network recon and vulnerability *identification* during
**authorized internal penetration tests**. Runs a pipeline of established tools
(nmap, httpx, testssl.sh, ...), normalizes their output into one host-centric
schema, and serves it in a single console UI.

The value is the orchestration and the unified result set - not the scanners.

- `PRD.md` - what to build, in what order, what is out of bounds
- `PROJECT_STATE.md` - what is actually built and verified
- `recon-console/README.md` - how to run it and how to extend it

(`docs/PRD.md` and `docs/PROJECT_STATE.md` inside `recon-console/` are duplicates of
the root copies - keep them in sync if you edit either.)

## Non-negotiables

- **No exploitation.** Recon, enumeration, and vulnerability identification only.
  No payload delivery, no post-exploitation. That line is a product decision, not
  a backlog item.
- **The scope gate stays server-side.** `scope_confirmed` is enforced in
  `POST /api/scans`, never only in the UI. Any new entry point that can send
  packets must inherit the same gate.
- **Loopback by default.** The console binds `127.0.0.1`. It is itself a
  high-value target; do not widen the bind without auth in front.
- **Never scan anything that is not explicitly authorized.** Test only against
  loopback or a lab range you own.

## Layout

```
nyx/
  PRD.md, PROJECT_STATE.md     product + status (read before planning work)
  recon-console/
    app/main.py                FastAPI: REST API + serves the UI
    app/db.py                  SQLite via SQLModel (recon.db, gitignored-by-absence)
    app/models.py              Project / ScanJob / Asset / Service / Finding
    app/jobs.py                asyncio queue + worker + pipeline
    app/plugins/base.py        Plugin contract + AssetData/ServiceData/FindingData
    app/plugins/registry.py    tool catalog, availability, pipeline selection
    app/plugins/targets.py     scope-filtered discovered hosts (shared by naabu/nmap)
    app/plugins/web.py         shared web-port heuristic + URL host extraction
    app/plugins/tls.py         shared TLS-port heuristic
    app/plugins/*_plugin.py    one file per tool
    app/validation.py          target validation + scope allowlist
    static/index.html          the whole UI (one file, no build step)
    selftest.py                headless end-to-end pipeline test
    tests/test_core.py         unit tests, no tools or network
    run.sh                     Linux launch script
    run.ps1 / run.cmd          Windows launch scripts (no --reload)
```

## Commands

```bash
cd recon-console
pip install -r requirements.txt        # nmap must be on PATH
./run.sh                               # Linux -> http://127.0.0.1:8777 (--reload)
python selftest.py                     # real pipeline against 127.0.0.1, no server
python -m unittest discover -s tests   # 56 core tests, no tools or network needed
```

On Windows use `recon-console/run.ps1` (PowerShell) or `run.cmd`: they create
`.venv`, add `%USERPROFILE%\tools\<tool>` for httpx/subfinder/dnsx/naabu/tlsx/katana/nuclei,
and start uvicorn without `--reload` (with `--reload`, uvicorn selects the Selector
event loop on Windows and `create_subprocess_exec` raises `NotImplementedError`,
failing every tool step).

There is no lint config and no CI. `selftest.py` is the end-to-end smoke test (it
needs nmap and now fails loudly without it); `tests/` covers parsing, persistence,
dispatch and validation in isolation. Run both after touching `jobs.py`, `db.py`,
`models.py`, `validation.py`, or any plugin.

## Architecture contract (read before adding a tool)

`jobs._run_job` walks a plugin list from `registry.select(mode, profile, modules)`:

1. `is_available()` false -> log skip, continue (a missing binary is never an error).
2. `should_run(ctx)` false -> log skip, continue (conditional dispatch).
3. `await run(ctx)` -> `PluginResult`; assets are extended into `ctx.assets`
   so **later** plugins can dispatch on open services, `result.hostnames` is
   extended into `ctx.hostnames` for unresolved names (subfinder -> dnsx), then
   persisted.

Adding a tool = one `*_plugin.py` subclass + one import/entry in
`registry.PLUGINS` + (if it belongs in a full-assessment profile) a name in
`PROFILE_PIPELINE`. `main.py`, `jobs.py`, `models.py`, and the UI must not need
changes for a new tool - if they do, the contract is being violated and should be
fixed instead of special-cased. (The UI reads profile lists from `GET /api/tools`,
which serves `registry.PROFILE_PIPELINE`.)
Hard rules that fall out of the above:

- **Discovery tools lead** the pipeline order: subfinder -> dnsx (hostnames,
  domain targets only) -> naabu (fast connect port sweep -> live hosts) -> nmap
  (deep -sV on the live hosts or target) -> httpx/wafw00f/tlsx/testssl.sh/katana/nuclei.
  Later plugins dispatch on `ctx.assets` services; never reorder enrichment ahead
  of discovery.
- **Order is catalog order**, not user selection order (`registry.select`
  re-sorts). Do not rely on tick order.
- **A failing tool fails its step, not the job.** Catch per-plugin; `_finish(...,
  "failed")` is reserved for a crashed worker path.
- **Results are written as they are produced** (`_persist` merges one `Asset` row
  per IP per job, dedupes `Service` on port+protocol and fills empty
  name/product/version on a duplicate; `Asset.status` upgrades `resolved` -> `up`).
  Preserve that merging - engagement-wide queries depend on it.
- **Never block the event loop.** Subprocesses go through `Plugin._exec` (async,
  with timeout). No `subprocess.run`.
- Scan output goes to a per-job temp dir (`tempfile.mkdtemp`), not the repo.
- **Validate before enqueueing.** `app/validation.py` is the only place that
  decides a target is legal (IP / CIDR <= /16 / hostname / http(s) URL). Everything
  downstream assumes it already ran, and a target ends up in an argv list - never
  accept one that starts with `-` or contains whitespace.
- **Gates live server-side.** `scope_confirmed` and the extended profile's
  `aggressive_ack` are checked in `create_scan`, not just in the UI. Discovered
  hosts (resolved subdomains, naabu live IPs) are only probed if they pass
  `current_allowlist()` via `plugins/targets.py:discovered_hosts`; IPs and domains
  follow the same entry rules as the target gate.
- **Tool binaries.** ProjectDiscovery tools (`httpx`, `subfinder`, `dnsx`,
  `naabu`, `tlsx`, `katana`, `nuclei`) are single executables under
  `%USERPROFILE%\tools\<tool>` on this machine; wafw00f is installed in
  `recon-console/.venv/Scripts`. nuclei also needs its templates once:
  `nuclei -update-templates` (lands in `~/nuclei-templates`).

## Conventions

- Python 3.11+ style already in use: `from __future__ import annotations`,
  dataclasses for the plugin schema, SQLModel for tables, type hints everywhere.
- Comments explain *why* (see the module docstrings) - match that density; do not
  narrate obvious code.
- `static/index.html` is one file, Tailwind via CDN, vanilla JS, polling every 2s.
  Keep it build-step-free; no framework until the PRD says otherwise.
- Cite `file:line` when reporting on the code. Run `python selftest.py` after edits.
- Never commit unless explicitly asked.

## Status and next work

M0 (foundation) is done and verified: async jobs, plugin system, DB, UI, SSE
live log, scope gate + `RECON_SCOPE` allowlist, and a 10-tool pipeline (subfinder,
dnsx, naabu, nmap, httpx, wafw00f, tlsx, testssl.sh, katana, nuclei; testssl.sh
is unavailable on Windows by design). 56 unit tests cover parsing, persistence,
dispatch, gates and plugin contracts; the pipeline was verified live on a real
target.

Suggested order for M1 (from `PROJECT_STATE.md`):

1. Internal/AD plugins - NetExec (`nxc`), enum4linux-ng, ldapdomaindump
2. Credentialed re-run (creds in `PluginContext`, enrichment-only against known hosts)
3. Scope allowlist + exclude list
4. Findings/Assets filtering + report export
5. Production hardening - Celery/Redis, SSE/WebSocket, auth, Postgres

## Gotchas

- **`httpx` on PATH may not be ProjectDiscovery's httpx.** This machine has
  `~/scoop/apps/miniconda3/.../scripts/httpx` (the Python HTTP client). That is why
  `Plugin.version_marker` exists: a plugin whose name collides with another binary
  must set one (`HttpxPlugin` uses `"projectdiscovery"`), or Tool Management will
  report a false positive and the plugin will just log "no output".
- **nmap** is installed via scoop (`scoop install nmap`) but without Npcap it runs
  in connect mode, so `-O` aborts with no XML; `NmapPlugin` retries without `-O`
  and derives `os_guess` from CPE/extrainfo instead. Install Npcap for SYN scans
  and real OS detection.
- `recon.db` is created next to `recon-console/` on first run and is not committed;
  delete it to reset state.
- Jobs are **not durable across a restart** (in-memory asyncio queue) - a queued
  or running job disappears with the process.
- `jobs.enqueue` must stay thread-safe: `POST /api/scans` is a sync endpoint, so
  FastAPI runs it off-loop. It goes through `loop.call_soon_threadsafe`; a direct
  `_queue.put_nowait` from that thread can leave a job queued indefinitely.
- The UI's live log is Server-Sent Events (`GET /api/scans/{id}/stream`) with a
  2s polling fallback when the stream fails or the job is already finished.
- `testssl.sh` is a bash script needing `hexdump` and one of `dig`/`host`/`nslookup`;
  `is_available()` checks all of them. It is reported unavailable on Windows
  (PATHEXT has no `.sh`, and the deps are missing), so run it in WSL/Linux.
- **subfinder passive sources are noisy** (free sources can return thousands of
  fake names; `example.com` returned 25k). `SubfinderPlugin` caps at 500 with a
  truncation finding, and `dnsx -auto-wildcard` drops wildcard answers so only
  real resolved names become assets.
- **naabu and nmap both emit assets for one host** now; `web_endpoints()` and
  `tls_targets()` dedupe so httpx/wafw00f/tlsx/testssl/katana/nuclei do not double-probe.
- **nuclei needs templates** (`~/nuclei-templates`); without them it exits rc 1
  with "no templates provided for scan", which `NucleiPlugin` logs with the
  install hint instead of failing the step. Two passes: web endpoints with the
  default set, then non-web TCP services with `-t <templates>/network`. Always
  `-duc`, `-severity low,medium,high,critical` (info is noise) and
  `-etags dos,fuzz` (no DoS/fuzz templates). `-ni` (no interactsh, OAST skipped)
  is the default; `RECON_NUCLEI_OAST=1` enables interactsh (lab only).
  `RECON_NUCLEI_TEMPLATES` (os.pathsep list) runs custom templates in their own
  pass against web endpoints (or services if no web endpoints) - do NOT pass the
  whole `~/nuclei-templates` root as `-t`, that pulls in cloud/code/headless/file
  templates and makes a scan many times slower. The full default set (~7.6k low+
  templates) takes several minutes per web endpoint, CPU-bound on template
  loading; raising `-c`/`-rl` did not make it faster. `is_available()` checks the binary only, not the templates.
