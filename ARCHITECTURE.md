# must-fix architecture

This document describes how must-fix is built: its components, how a check flows through them, how
software is matched to vulnerabilities, the data formats, the external services it uses, and how to
operate and extend it. It's for a developer working on must-fix or someone forking it. How to install
and use must-fix is in `README.md`, and `DESCRIPTION.md` explains for users how it works.

---

## 1. What it does

must-fix answers one question: *which software is affected by vulnerabilities that attackers are
actually exploiting, and what should be updated?*

It gathers software inventories, finds the CVEs that affect each item, keeps only those on
**VulnCheck KEV** (VulnCheck's list of known exploited vulnerabilities), and writes a report that
groups them into concrete actions ("upgrade X to Y"). Next to them it lists the CVEs that **EPSS**
(FIRST's daily model of how likely each CVE is to be exploited in the next 30 days) rates likely to
be exploited, since KEV only knows about exploitation once it has happened.

Inventories come from five places:

| Source | How it arrives | When it's checked |
|---|---|---|
| This host's OS packages | Its `/etc/os-release` and package database mounted read-only into the scheduler | Nightly |
| The images of this host's running containers | Read by Trivy through a read-only proxy for Docker's API, which is optional (`COMPOSE_PROFILES=containers`, `SCAN_CONTAINERS`) | Nightly |
| A software list (Markdown table) | File at `SOFTWARE_LIST_PATH`, mounted read-only | Nightly |
| Other LAN machines | `POST` to the API (`send-inventory.sh`), which is optional (`COMPOSE_PROFILES=api`) | Immediately, then re-checked nightly |
| Ad-hoc lists from Claude Code | MCP tools on the MCP server | Immediately, nothing stored |

Two matching strategies are used, and the distinction runs through the whole codebase:

- **Distro packages** (Ubuntu, Debian, RHEL family, Amazon Linux, SUSE, Photon OS, Azure Linux,
  Alpine) are matched **exactly** by Trivy, using
  each distribution's own security notices, so backported fixes are recognised. So are the packages
  in the images of running containers, which Trivy scans as images.
- **Everything else** (hand-written lists, the software list, OpenWrt and other unsupported
  systems) is matched **by name** to NVD products, then by version against NVD's CVE records.

---

## 2. Components

```
                       ┌────────────────────────── must-fix (docker compose) ──────────────────────────┐
 LAN host ── POST ───▶ │ api (:8090)          ─┐                                                     │
 send-inventory.sh     │                         │   Trivy client calls      ┌──────────────────────┐ │
                       │ mcp (:8091)           ─┼──────────────────────────▶│ trivy-server (:4954) │ │
 Claude Code ── MCP ─▶ │   + /upload/<ticket>    │                           │ vulnerability DB     │ │
 (desktop)             │                         │                           └──────────────────────┘ │
                       │ scheduler (no port)   ─┘                                                     │
                       │   daily: must_fix.py, then `claude -p /must-fix` (action plan)               │
                       │ docker-proxy (no network, optional) ── socket file ──▶ scheduler: lists the  │
                       │   running containers, whose images Trivy reads; it has docker.sock, read-only│
                       │                                                                              │
                       │ ./data: reports/ inventories/ kev/ cache/ maps/      (bind mount, all services)│
                       └──────────────────────────────────────────────────────────────────────────────┘
 External: VulnCheck API (KEV download, NVD 2.0 mirror, optional paid data) · Anchore's NVD additions (GitHub) · NIST NVD CPE feed (weekly) · distro package
           indexes (Ubuntu/Debian/Alpine mirrors) · Trivy DB (ghcr.io, fetched by trivy-server) ·
           FIRST EPSS scores (daily) · OpenWrt's repositories (GitHub, weekly, OpenWrt's plug-in) ·
           Trivy's Java database (mirror.gcr.io or ghcr.io, with SCAN_CONTAINER_JAVA) ·
           Metasploit's and Nuclei's lists (GitHub, daily, without VULNCHECK_PAID)
```

| Service | Process | Purpose | Mounts |
|---|---|---|---|
| `trivy-server` | `trivy server` | Holds the Trivy vulnerability DB (volume `trivy-db`, ~1.7 GB) and keeps it updated (a ~146 MB download about daily). Every scan in the project is a Trivy **client** of this server | `trivy-db` |
| `api` | `python3 /app/api.py` | Receives package lists from LAN hosts, returns their report, stores the list | `./data`, `TLS_DIR` at `/tls` (ro) |
| `mcp` | `/opt/venv/bin/python /app/mcp_server.py` | MCP server for Claude Code, plus the file-upload endpoint | `data/kev`, `data/cache`, `data/maps`, `data/users`, `data/reports` (ro), `TLS_DIR` at `/tls` (ro), `DESCRIPTION.md` (ro) |
| `scheduler` | `python3 /app/scheduler.py` | Runs the report daily, then Claude Code headless, and the plug-ins weekly (§6.6) | `./data`, `/etc/os-release` and the package database `HOST_PKG_DB` under `/host/root` (ro), `/etc/hostname` (ro), software list (ro), the installation's plug-in folder `PLUGINS_DIR` at `/plugins` (ro), the volume `docker-proxy` at `/docker-proxy` |
| `docker-proxy` | HAProxy (`tecnativa/docker-socket-proxy`) | Optional: a read-only proxy for Docker's API, through which the scheduler lists the running containers and Trivy reads their images (below) | `/var/run/docker.sock` (ro), `docker-proxy/haproxy.cfg.template` over the image's (ro), the volume `docker-proxy` |

`api`, `mcp` and `scheduler` share one image, `must-fix:local`, built from `mustfix/Dockerfile`.
Only the `mcp` service has a `build:` key, so a build produces one image (see §8); the others have
`pull_policy: never`. The `api` service is optional: it's in the Compose profile `api`, so it runs
only when `.env` sets `COMPOSE_PROFILES=api`. The key is on `mcp` because Compose builds only for
services it starts. `docker compose run api` still works without the profile. The `docker-proxy`
service is optional too, in the profile `containers` (`COMPOSE_PROFILES=containers`, or
`api,containers` with the API), so that no installation gives a container the Docker socket unless it
asks to.

All containers run with a read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges` and a
tmpfs `/tmp`, and `docker-proxy` with a tmpfs `/run` too, where HAProxy writes its process ID file. They run as root inside the container because `./data` on the host is root-owned;
without capabilities, root can still only write where file ownership allows.

Only `api` and `mcp` publish ports. `trivy-server` is reached only on Compose's internal network, and
`docker-proxy` has no network at all (`network_mode: none`).
**Host networking** is an option, for a host where Docker's published ports would bypass its
firewall (Docker's own rules come before UFW's): `docker-compose.host-network.yml`, selected with
`COMPOSE_FILE=docker-compose.yml:docker-compose.host-network.yml` in `.env`, holds only the
differences. Every service then uses the host's network, except `docker-proxy`, which has none either
way, and nothing is published (`ports: !reset []`):
`api` and `mcp` listen on the host's ports 8090 and 8091 themselves, `trivy-server` on `127.0.0.1:4954`
only, and the others reach it there (`TRIVY_SERVER`). Everything else is as without it.

**The Docker proxy.** Scanning the images of the running containers (§4.1) needs Docker's API, and
access to the Docker socket is root on the host, so the socket is mounted, read-only, only into
`docker-proxy`, never into must-fix's own containers. It's HAProxy, with the image's rules
(`haproxy.cfg.template`, which its entrypoint fills in at start) replaced by must-fix's copy,
`docker-proxy/haproxy.cfg.template`, the same but for one rule: GET only, and of Docker's API only the
list of running containers (`/containers/json`, the containers rule narrowed to it), the images
(`IMAGES=1`: an image's details, history and export among them), `/_ping` and `/version`; everything
else gets 403. The image's own containers rule allows any GET under `/containers`, which would reach
every container's settings with its environment, its files, folders mounted from the host included,
and its logs. Through the images it can still read every image, export included, so anything baked
into one. It has no network and listens only on a socket file, `/docker-proxy/docker.sock`
(`BIND_CONFIG`), in the volume `docker-proxy`, which only it and the scheduler mount; the scheduler
finds it through `DOCKER_PROXY_SOCKET`. So it's the same under host networking, where a port on
127.0.0.1 would be open to the host and to every container on the host's network.

**Bans.** The MCP server serves on `bans.listeners`' sockets, one for IPv4 and, where the machine has
IPv6, one for IPv6 only (`IPV6_V6ONLY`, so an IPv4 client keeps its own address rather than an
IPv6-mapped one, whose /64 would cover every IPv4 client). After `BAN_AFTER_FAILURES` failures (bare
401s, and connections closed for slow request headers, below; default 10; 0 turns bans off) from an
address within an hour, the sockets' `accept()` resets that address's new connections at once, before
any TLS or HTTP, for `BAN_HOURS` (default 24), logged as `banned <address> for <hours> hours after <n>
failed attempts`. A request with a valid token resets an address's count. An IPv6 address is counted
and banned with its /64. The machine itself (127.0.0.0/8, `::1`) and the default gateway
(`/proc/net/route`; Docker's under standard networking, from which Docker's proxy relays some outside
connections) are never banned. Bans live in memory, in tables that drop expired entries and are capped
at 10,000 addresses, and each is recorded in `data/bans/history.jsonl` (`bans.HISTORY`, mounted into the
MCP container only), one JSON line with when, the address, how long, until when and the reasons for the
failures that led to it. At start the MCP server reloads the bans still in force (`bans.restore`; none
when bans are off), so a restart doesn't lift them, and `python3 /app/bans.py history` lists the record,
newest first. It's only appended to and kept: bans are rare. This relies on asyncio's own event loop calling the listening socket's
`accept()`, which it does but doesn't promise, so uvicorn runs with `loop="asyncio"` (uvloop would
accept in C). Fail2ban inside the container isn't used: it would need the `NET_ADMIN` capability, and
under host networking it would change the host's own firewall. Only the MCP server has bans; the API
is for the LAN.

**Slow clients.** Every open connection takes one of the process's file descriptors (by default at
most 1,024 in a Docker container). uvicorn sets no time limit on a request's headers or body, while
its keep-alive timer only runs until the next byte arrives, and the API's `ThreadingHTTPServer` sets
none at all, so a client could otherwise hold connections open indefinitely by sending a request a
byte at a time, or nothing at all, or on the MCP server by announcing a body and sending one byte of
it after the answer. On the MCP server that needs no token; on the API a machine that's merely stuck
(a hung script, a retry loop) would do it too. Both servers have these limits, with the same settings
in `.env`; `connections.py` holds what they share:

- **Connections per address.** A new connection from an address that already holds
  `CONNECTIONS_PER_ADDRESS` (`connections.MAX_OPEN`, default 20; 0 for no limit) open is reset as it's
  accepted, before any TLS or HTTP (`connections.reset`), counted per address as bans count it
  (`connections.key`, `connections.admit`), and logged as `too many connections from <address>: ...`
  once each time the address reaches the limit. On the MCP server, the listening sockets' `accept()`
  does it, as for a ban (an accepted connection is a `bans._Counted` socket, whose `close()` releases
  its place). On the API, `api.Server.verify_request` does it, which socketserver calls in the
  accepting thread right after `accept()`, before the request's thread starts; `close_request`, which
  socketserver calls once for every accepted connection, releases the place.
- **Time limits.** `TLS_HANDSHAKE_SECONDS` (default 10) for the TLS handshake, `HEADER_SECONDS`
  (default 10) for a request's headers and `BODY_SECONDS` (default 60) for its body after the headers.
  A connection that misses the header or body limit is closed and logged as `closed a slow connection
  from <address>: ...`. A request that arrived in time isn't limited, however long its answer takes.
  - On the MCP server (`slowclients.py`), the handshake's limit is set as asyncio's module-wide
    default (`slowclients.limit_tls_handshake`), since uvicorn passes none and asyncio's own is 60
    seconds. Then the server's HTTP protocol, `slowclients.Protocol` (uvicorn's h11 protocol with a
    timer, following h11's state of the client's side), closes a connection whose request headers
    haven't all arrived `HEADER_SECONDS` after the server started waiting for them (when the
    connection is ready, and again after each answer on a kept-alive connection), or whose body hasn't
    `BODY_SECONDS` after its headers, and counts it as a failure for bans. A request answered before
    its body has all arrived (a bare 401, or the MCP SDK's 413 for a body over its limit of 4 MiB,
    declared or streamed) is closed once answered, since uvicorn would only read and drop the rest.
  - On the API (`api.py`), the handshake is done at the start of the request's thread
    (`Handler.setup`) with the socket's timeout set to `TLS_HANDSHAKE_SECONDS`, which Python's `ssl`
    applies to the whole handshake as one deadline; one that times out is closed without a log line.
    The request is read through `api._Reader`, which before each read sets the socket's timeout to
    the time left until a deadline: `HEADER_SECONDS` after the handshake (after accepting, over plain
    HTTP) for the request line and headers, `BODY_SECONDS` after the headers for the body. A timeout
    per read would start again with every byte. Between reads the socket has no timeout, so the answer
    isn't limited. The API answers with HTTP/1.0 and closes each connection after its answer, so a
    request answered before its body arrived is closed too. The API has no bans.
- **Memory.** The mcp container may use at most `MCP_MEMORY_LIMIT` and the api container
  `API_MEMORY_LIMIT` (default `5g` each; `mem_limit` and `memswap_limit` in `docker-compose.yml`), so
  that nothing can take memory from the host's other services. Past it, the kernel stops a process in
  the container: a check fails, or the server stops and Docker restarts it. A scan's memory grows with the size of its list, so each server runs at most its own
  number of package-list scans at once (`MCP_CONCURRENT_SCANS`, §4.3; `API_CONCURRENT_SCANS`, §4.2;
  default 2 each). The default limits leave room for two scans of a large server's package list at
  once and the weekly rebuild of the NVD product index; on a machine with less memory, both settings
  are lowered together.

The machine itself and the default gateway aren't limited, as they aren't banned. Not limited: a
client spread over many addresses, which only the host's firewall can stop.

`api` and `mcp` serve HTTPS when the certificate exists that `.env` names: the folder `TLS_DIR`
(default `data/tls`, or certbot's `/etc/letsencrypt`) is mounted read-only at `/tls`, and `TLS_CERT`
and `TLS_KEY` name the certificate chain and its key in it (default `fullchain.pem` and
`privkey.pem`). Otherwise they serve plain HTTP. `tls.context` builds the TLS context both use,
following the NSA's advisory of December 2026: TLS 1.3 only; key exchange on the post-quantum hybrid
X25519MLKEM768 whenever the client supports it, else on P-384 (`tls.GROUPS`, set with Python 3.15's
`SSLContext.set_groups`; the image's OpenSSL 3.5 has X25519MLKEM768); AES-256 first. A renewed
certificate is picked up at the next handshake, without a restart, so a separate certbot container
can renew it. Their health checks use HTTPS when the certificate exists and don't verify it, because
it names the host, not 127.0.0.1.

---

## 3. Code map (`mustfix/`, copied to `/app` in the image)

| File | What's in it |
|---|---|
| `core.py` | What several modules share: `USER_AGENT`, `now_iso`, `atomic_write` and version comparison (`vkey`, `vcmp`) |
| `inventory.py` | **Inventories:** dpkg list parsing and conversion to a CycloneDX SBOM shaped like Trivy's own output, SBOM checks, `HOST_RE`. **Trivy:** `scan_sbom` runs `trivy sbom`, `scan_rootfs` runs `trivy rootfs` (this host's package database) and `scan_image` runs `trivy image` (a running container's image, through the Docker proxy, with its temporary folder, its cache folder per Trivy version and the Java settings) against the server with a compact tab-separated template |
| `containers.py` | The Docker containers running on this host, through the Docker proxy's socket file (`SOCKET`, `DOCKER_PROXY_SOCKET`): their images, each once with its containers' names, `CONTAINER_EXCLUDE` applied, and whether it came from a registry (`running`) |
| `software_list.py` | **Software list:** Markdown table parsing and classification (ecosystem / purl / cpe / by-name), and checking the entries (`scan_software_list`: Trivy for packages, `matching.product_cves` for products) |
| `vulncheck.py` | **VulnCheck's API:** `vulncheck_get` (12 h in-memory cache, ~600 req/min throttle, retry on 429) and `nvd_get` (its NVD 2.0 mirror); backup downloads with their checksum check; `paid_on` |
| `matching.py` | **Matching by name in NVD:** `cpe_names`, `product_cves`, `cve_affects`, fixed versions. **KEV CVE records:** `refresh_kev_store` (KEV CVEs NVD hasn't analysed, with VulnCheck's and Anchore's analyses) |
| `exploitation.py` | **KEV:** download, cache, parse (`load_kev`). **EPSS:** daily download and lookup (`epss_scores`). **Ready-made attack tools** (VulnCheck's free plan): Metasploit's modules and Nuclei's templates for each CVE, downloaded daily (`attack_tools`), and the free evidence of exploited CVEs (`free_evidence`). **Paid VulnCheck data:** `paid_evidence` (exploit intelligence, which also names the ready-made attack tools, ransomware and botnet names) |
| `reporting.py` | **Reports:** `build_host_report` (with the uncertain identifications kept apart, `_uncertain`), `render_host_markdown`, `render_report_markdown` |
| `cve_info.py` | **CVE details:** `cve_details` (the MCP tool's answer) |
| `checks.py` | On-demand checks. **Package-list parsing:** apt list, dpkg -l, dpkg-query (both forms), rpm -qa (both forms), apk info -v, apk list (Alpine and OpenWrt), pip freeze, npm ls, and a distribution's reading rules (`parse_package_text`). **OS handling:** `parse_os`, codename inference, unsupported-OS detection. **Distro SBOMs:** deb/rpm/apk CycloneDX. **Source names:** `source_map` (distro package indexes). **RPM epochs:** `_rpm_cmp`, `_hidden_epoch_fixed`. **Name resolution:** `resolve_product`, `resolve_items`, guessing what a misspelt or misspaced name means (`_guess`), and a distribution's declared products (`_declared`). **Entry points:** `check_packages`, `check_software`, `find_product`, `list_command` |
| `products.py` | The NVD product index: building it from the NVD CPE 2.0 feed, `search`, `candidates`, `has_version`, `has_release_line`, `has_sub_versions`, `named_exactly`, `exists`, `title`, and the guesses at misspelt or misspaced names from its word tables (`correct`, `join`, `split`) |
| `spelling.py` | Guessing what a misspelt or misspaced name means from the words of NVD's product names: the index's word tables (`build`), a typo corrected (`correct`), two words joined (`join`), a word split in two (`split`) |
| `declared.py` | **Packagers' declarations** (§6.6): the plug-ins' registries (`plugins.json`), running the plug-ins and writing their data files (`refresh`, and weekly `ensure`; the scheduler only), and the lookups checks use: a package's declared products (`products_for`), the distribution of an OS (`distro_for_os`), and its list command and reading rules (`list_command`, `rules`) |
| `plugins/` | must-fix's own plug-ins: the shipped registry (`plugins.json`, OpenWrt's entry with its list command and reading rule) and OpenWrt's program (`openwrt/declarations.py`, which reads `PKG_CPE_ID` from OpenWrt's repositories and states the contract every plug-in keeps) and its baseline (`openwrt/baseline.json`) |
| `plugin_compare.py` | For a plug-in's author: what each setting of its `merge` would do to a sample package list (search's guesses beyond the declared products by group, and how many of each every setting, `add` included, checks; what `prefer` and `replace` stop checking, with titles and groups; with `--cves`, the same in CVEs and the CVEs each would lose; how to choose), deciding nothing (§9) |
| `name_map.py` | The learned name map (load, get, verified `set_mapping`, remove), must-fix's own shipped map (`shipped-name-map.json`, read by `get` after the installation's map; `shipped`), and its command line, whose search the nightly Claude skill uses |
| `must_fix.py` | The report run: the store of KEV CVE records, this host's packages, the software list, stored LAN inventories, the images of the running containers (`scan_images`); diff against the previous report; write files; delete dated reports older than `REPORT_KEEP_DAYS` (`prune_reports`) |
| `scheduler.py` | The daily loop; `--now`; the weekly refresh of the packagers' declarations (`declared.ensure`); the headless Claude step and its result check; then the email (`nightly`) |
| `mailer.py` | Emailing the nightly report (`send_report`): the action plan and summary, the full report attached, or that the run failed; over TLS only, the certificate verified; an HTML version converted from the report's Markdown with `MAIL_FORMAT=html` |
| `api.py` | HTTP API for LAN hosts (`ThreadingHTTPServer`, stdlib only), with the limits on clients' connections (`Server`: connections per address; `Handler` and `_Reader`: time limits on the TLS handshake, the request's headers and its body) and at most `API_CONCURRENT_SCANS` scans at once (§2, §4.2) |
| `tls.py` | The TLS context of `api.py` and `mcp_server.py` (`context`): the HTTPS profile and picking up a renewed certificate (§2) |
| `connections.py` | What `api.py` and the MCP server share about clients' connections (§2): how an address is counted (`key`: an IPv6 one by its /64, never the machine itself or the default gateway), the limit on each address's open connections (`admit`, `release`, `MAX_OPEN`), the reset of a refused connection (`reset`), and the time limits' settings (`TLS_HANDSHAKE_SECONDS`, `HEADER_SECONDS`, `BODY_SECONDS`) |
| `mcp_server.py` | MCP server (MCP Python SDK 2.x `MCPServer`, streamable HTTP, stateless): the tools and the roles they allow, upload tickets |
| `bans.py` | The MCP server's bans: counting refused requests per address, banning one that has too many, recording each ban and reloading those still in force at start (`restore`; `bans.py history` lists them), and the listening sockets (IPv4 and IPv6) that reset a banned address's connections, and those beyond its limit (`connections.admit`), before TLS (§2) |
| `slowclients.py` | The MCP server's limits on slow clients: its HTTP protocol (uvicorn's h11 protocol with time limits on each request's headers and body, closing a connection that misses one and counting it for bans, and closing one answered before its body arrived) and the TLS handshake's time limit, with the times from `connections.py` (§2) |
| `auth.py` | The MCP server's ASGI middleware: a user's token for every request, `/health` only for the machine itself, live upload links to the upload handler, and one bare 401 for anything else, logged with its source address |
| `users.py` | The MCP server's users (`data/users/users.json`: email, role, their token's SHA-256), looking up a presented token, and the command that adds, lists, revokes and reissues them |
| `ratelimit.py` | The MCP server's per-user limit on checks (`RATE_LIMIT` a minute), counted in memory |
| `.claude/skills/must-fix/SKILL.md` | Instructions for the nightly Claude step |
| `send-inventory.sh` | POSIX shell client for LAN hosts |
| `Dockerfile` | `python:3.15-slim-trixie` (Debian 13 with Python 3.15, pinned digest), its OpenSSL upgraded to Debian's latest at build + venv with the `mcp` SDK (pinned) + Claude Code's native program (pinned npm version, installed with npm in a `node:22-trixie-slim` build stage, pinned digest; Node isn't in the image) + the Trivy binary copied from the pinned Trivy image |

Only `mcp_server.py` needs the MCP SDK (in `/opt/venv`), and `auth.py` and `slowclients.py`, which it uses, the SDK's `anyio`, and `uvicorn` and `h11`.
Everything else is Python standard library, so it runs with the system `python3` (3.15 in the image; the code targets 3.10+, except `tls.py`,
which needs Python 3.15 and OpenSSL 3.5 or later).

---

## 4. How a check flows

### 4.1 Nightly run (`scheduler.py` --> `must_fix.py` --> Claude)

1. `scheduler.py` sleeps until `SCHEDULE_TIME` (container `TZ`). It refreshes the packagers' declarations
   when a distribution's data file is missing or a week old (`declared.ensure`, §6.6); a failure is
   logged and never stops the run. Then it runs `must_fix.py`.
2. `must_fix.py` takes a lock (`data/.lock`), loads or refreshes KEV and the store of KEV CVE
   records (§6.5), then:
   - **This host:** reads the distribution and release from its `os-release` and has Trivy scan its
     package database (§5.1).
   - **Software list:** parses the Markdown file. Entries without a Match are resolved by name
     (§5.2), which builds the product index first if it's missing.
   - **LAN inventories:** scans every file in `data/inventories/` and flags lists older than
     `STALE_DAYS`.
   - **The images of the running containers,** with `SCAN_CONTAINERS` on (otherwise the Docker proxy
     isn't asked at all): lists the running containers through the Docker proxy (§2,
     `containers.running`), leaves out those whose names match a `CONTAINER_EXCLUDE` pattern
     (comma-separated, `fnmatch`'s `*`, `?` and `[...]`), and has Trivy scan each image once, however many
     containers use it, by its ID (`inventory.scan_image`: `trivy image --image-src docker --docker-host
     unix://<DOCKER_PROXY_SOCKET>`), its OS and language packages, as Trivy matches an image's. Trivy
     exports an image whose layers the Trivy server doesn't have yet to a temporary file, up to the
     image's size, in `data/cache/trivy-tmp/`, on disk (the scheduler's `/tmp` is in memory), which is
     emptied before each scan, since a scan killed at its time limit leaves its file. Its cache folder is
     `data/cache/trivy/<Trivy's version>/`, the other versions' folders deleted, so that an upgraded
     Trivy fetches its own Java database rather than failing on one it can't read. Java archives
     (`.jar`, `.war`, `.ear`, `.par`) need Trivy's Java database, about 1 GB, without which Trivy fails
     the whole scan: with `SCAN_CONTAINER_JAVA` off (the default) Trivy skips them (`--skip-files`), so
     it never fetches it; on, Trivy is told not to update its copy (`--skip-java-db-update`) while the
     copy was downloaded less than `JAVA_DB_REFRESH_DAYS` days ago (default 90), after which Trivy
     fetches a new one by its own rule (the copy past its `NextUpdate` and downloaded over a day ago),
     the next time it reads it: only while analysing a layer the Trivy server hasn't analysed before,
     since it reuses the server's analysis of the others. Each image's report is the host
     `image <name>`, the name being the reference Docker lists for its first container in name order
     (`image debian:12`), without its digest when it's pinned by one and has a tag, and with the digest
     cut to 12 digits when it has no tag, so that tables stay narrow (`containers._name`); its source `running containers: <names>`; its section says to pull a newer
     image and recreate its containers, for one pinned by digest to pin a newer one where the digest is
     set (pulling gives it again unchanged), and for an image that didn't come from a registry to rebuild
     it, and, with Java off, that its Java software wasn't checked. A proxy that can't be asked is one
     error line naming its socket file, and an image that can't be scanned one of its own.
   - Builds one host report per machine, diffs it against the previous `latest.json`, and writes
     `reports/must-fix-<UTC>.{md,json}` plus `latest.{md,json}`.
3. If a Claude credential is configured, `scheduler.py` runs
   `claude -p "/must-fix" --model <CLAUDE_MODEL> --allowedTools <list> --permission-prompts none`
   (`CLAUDE_MODEL` defaults to `opus`) with working directory `/app`. Claude Code finds the skill in
   `/app/.claude/skills/must-fix/`. The skill:
   1. reuses the fresh report
   2. **looks up the NVD products of unmatched names** (§5.3), to propose them in the plan for an
      admin to save
   3. replaces `<!-- ACTION-PLAN -->` in both Markdown reports with the plan
4. `scheduler.py` checks that the placeholder is gone, because Claude can exit 0 without having
   edited anything. If it's still there, it retries once, then logs a warning. A plan that was
   written is then checked against the report (`scheduler.check_plan`): every CVE ID, version and
   `### <host>` heading it names must be in `latest.json` (a version as written or as the start of a
   longer one, `0.58` in `0.58.0`; a number followed by `%` is a percentage, such as an EPSS score,
   which the skill has Claude write as the report does), and every product ID it proposes
   (`cpe:2.3:<part>:<vendor>:<product>`, whose `2.3` isn't read as a version) must be in NVD's product
   index (`products.exists`). The scheduler writes the plan's first line in both Markdown reports:
   when it was written, and "checked against the report" or what the report doesn't have, then the
   proposed products NVD doesn't have ("not in NVD: ..."). The plan is kept either way, and the result
   is logged.
5. If `MAIL_TO` is set, `mailer.send_report` emails the report: subject with the updates to install,
   the exploited CVEs new since the previous run and any errors; body with the action plan and the
   summary, cut from `latest.md` (from `## Action plan`, then `## Summary` up to the first host's
   section); `latest.md` attached under its dated name. When `latest.json` is older than the run's
   start, the run wrote no report, and the email says it failed. It's sent over TLS only (SMTP_PORT
   465 TLS from the start, any other STARTTLS, which the server must offer), with the certificate
   verified against the system's authorities; a failure is a warning in the log, never a failed run.

### 4.2 LAN API (`POST /v1/must-fix/<host>`)

The API runs only with `COMPOSE_PROFILES=api` (§2). `Authorization: Bearer <LAN_TOKEN>` is required. The body is either the dpkg inventory format
(§6.1) or a CycloneDX/SPDX SBOM (detected by a leading `{`). The list is stored in
`data/inventories/<host>.txt` or `.sbom.json`, scanned at once, and the report is returned as Markdown
(default) or JSON (`?format=json`). At most `API_CONCURRENT_SCANS` (default 2) scans run at once; a
submission waits up to five minutes for a place, then gets 503. The connection limit and the time
limits of §2 apply.

### 4.3 MCP tools (`mcp_server.py`)

| Tool | Does |
|---|---|
| `check_packages(text, os, label, include_critical)` | Package-manager output --> report. Supported distros go through Trivy; unsupported ones (detected from `os`, or automatically for OpenWrt's `feeds/...` origins) fall back to matching by name, the list read with its distribution's reading rules first and each package with the products its packagers declare (§5.2) |
| `get_upload_url(os, label, include_critical)` | Returns a single-use URL for uploading a file with `curl`, so big lists don't pass through the model. For an OS whose plug-in names a list command (`checks.list_command`), the reply starts with it, so a client learns how to list that system's packages; the tool's description says to call it with the OS before fetching a list from a system Trivy doesn't cover. With HTTPS, the reply also says the server needs TLS 1.3 with X25519MLKEM768 or P-384 key exchange, since a `curl` without TLS 1.3 (Windows 10's) fails at the handshake without saying why. Tickets live in memory: 10 minutes, 5 attempts, 5 MB, lost on restart |
| `check_software(items, label, include_critical, include_all)` | Hand-written `[{name, version, match?}]` --> report, matched by name. `include_all` also lists every other CVE found (at most the 250 most severe) |
| `cve_details(cves)` | How serious up to 20 CVEs are, for the user to judge (`cve_info.cve_details`): at a glance; for admins, your machines (each host in `reports/latest.json` that has it, with installed and fixed versions, its list and the Snap note's false-positive warning; software checked under a guessed name as an uncertain identification, with what it was taken as; an advisory with a GHSA number whose text names the CVE, to check whether it's the same flaw; a host without it is "not affected" only if the CVE was on KEV when the report ran, since the report keeps only listed CVEs); NVD's and the KEV list's descriptions, the CVSS vector in words, CISA's assessment (SSVC: exploitation, automatable, technical impact, from NVD's record) and the weaknesses; exploitation in the wild (KEV and CISA dates, the first and latest exploitation reports; with `VULNCHECK_PAID`, the ransomware families, botnets and threat actors by name with their first and latest reports, and canary and honeypot sightings); the exploits (with paid data: count, maturity, commercial, first, first weaponised and latest, the five most dangerous by name; otherwise the KEV list's public exploits and, for any CVE, the ready-made attack tools: Metasploit or Nuclei at a glance, and their modules and templates by name, at most five of each); up to five advisory and patch links. About 2,500 characters per CVE. Nothing is added to reports |
| `find_product(name, version, candidates)` | Free-text product search, the name-map entry, what would be checked, and verification of proposed IDs |
| `remember_product(name, product_ids)` | Saves a verified name-map entry, tagged `claude (desktop)`. Admins only |
| `forget_product(name)` | Deletes a name-map entry (`name_map.remove`), e.g. a wrong one; must-fix's own (shipped) entries can't be deleted, and the answer says to override one with `remember_product`. Admins only |
| `get_host_report(host)` | Returns `latest.md` (or one host's section) with its age. Admins only |
| `help(detailed)` | A guide to what must-fix can do, with example requests, and how it works (its sources); the parts that depend on `VULNCHECK_PAID` follow the setting. With `detailed`, `DESCRIPTION.md` instead (mounted read-only at `/docs/DESCRIPTION.md`, since the image holds only `mustfix/`) |

Prompts: `host-report` appears in Claude Code as `/mcp__must-fix__host-report`, and `help` as
`/mcp__must-fix__help`, which shows the `help` tool's guide.

**Scans at once.** At most `MCP_CONCURRENT_SCANS` (default 2) package lists are scanned at once:
`check_packages` and the uploads to `get_upload_url`'s links, which scan a whole OS package list and
take the memory (`mcp_server.SCANS`, an anyio semaphore). A check waits for a place in the event loop,
so a waiting one holds no worker thread, for at most `mcp_server.SCAN_WAIT` (300 seconds), and holds
it from loading the KEV list until its report is made. Refused, `check_packages` answers `error: the
server is busy with other scans; try again in a few minutes`, and an upload gets 503 with that text
and keeps its ticket (the attempt counts); each is logged as `<email> from <address> <tool>: refused, server
busy`.
`check_software` isn't queued: its Trivy part covers only the language packages of a hand-written
list, and its time goes mostly to NVD lookups, which would hold a place for minutes.

**Users and roles.** Every request needs a user's own token (`Authorization: Bearer <token>`),
except `/health`, which is answered only for the machine itself (127.0.0.1 or `::1`, where the
container's health check comes from), and `/upload/<ticket>`, where a live ticket is the
authorisation. Anything else gets one bare 401, with no body and no header naming must-fix
(`auth.deny`; uvicorn's server header is off), and one log line, `auth failed from <address>:
<reason>`, with a fixed reason (`no token`, `wrong token`, `unknown upload link`, `health check from
outside`) and nothing the client sent. The address is the connection's own: uvicorn's reading of
`X-Forwarded-For` is turned off. The users are in `data/users/users.json`, managed with
`docker compose exec mcp python3 /app/users.py add|list|revoke|reissue` (README "Users and roles"):
each user's email, role, created and last-used dates, and only the SHA-256 of their token
(`secrets.token_urlsafe(32)`, shown once). `users.find` reads the file again whenever it has been
replaced, so a change applies from the next request, and records each user's last use at most once a
day. `auth.Auth` puts the user in the request's scope (`scope["state"]["user"]`), where the tools
read it (`mcp_server._user`); the SDK's `ctx.headers` aren't used for that, being client input.

An `admin` may do everything. A `user` may not use `get_host_report`, `remember_product` or
`forget_product` (the answer is `error: only admins can use <tool>`), and gets `cve_details` without
"Your machines": these show the server's nightly report, or change the name map that every check and
that report use. Each user may run `RATE_LIMIT` checks a minute (`check_packages`, `get_upload_url`,
`check_software`, `cve_details`, `find_product`; default 30, 0 for no limit), counted in memory
(`ratelimit.py`). Every tool call is logged with the user's email and the address the request came from
(`<email> from <address> <tool>: ...`, `mcp_server._who`), and an upload with the email of the user who
asked for its link and the address the upload came from.

The SDK's DNS-rebinding protection is turned off so that LAN hostnames work. Because every request
carries a token, a rebinding page can't use the server anyway.

---

## 5. Matching in detail

### 5.1 Distro packages (exact)

The package list is converted into a CycloneDX SBOM that mirrors what Trivy itself produces for an
image: an `operating-system` component (`name` = os id, `version`) and one `library` component per
package. Each package has a purl (`pkg:deb/ubuntu/...`, `pkg:rpm/rocky/...`, `pkg:apk/alpine/...`)
and Trivy properties `PkgType`, `PkgID`, `SrcName`, `SrcVersion`, `SrcRelease`, `SrcEpoch`. Trivy
then applies the distro's security data exactly as it would in an image scan.

Three details make this accurate:

- **Source package names.** Debian, Ubuntu and Alpine key their security notices on the *source*
  package (`openssl`, not `libssl3`). `dpkg-query` with `${Source}`, `rpm --qf %{SOURCERPM}` and
  `apk list` include it. `apt list`, `dpkg -l` and `apk info -v` don't, so `source_map` downloads the
  distro's package index (Packages.xz / APKINDEX) and maps binary --> source. Without it, most of a
  list's findings would be missed. An index the mirror doesn't have (a component the release lacks) is
  skipped; one that fails to download for any other reason makes the check warn, and the map made
  without it isn't cached, so the next check downloads them all again.
- **RPM epochs.** `rpm -qa` doesn't print epochs, so `openssl 3.5.9` looks older than a fix at
  `1:3.0.1`. `_hidden_epoch_fixed` drops findings where the version, ignoring the epoch, is already
  at or above the fix.
- **Package-URL namespaces.** SUSE packages need Trivy's own package-URL namespace (`suse`,
  `opensuse`), not the OS ID; with the OS ID, Trivy finds nothing for them.

**This host** is scanned differently: the scheduler mounts only the host's `/etc/os-release` and its
package database, read-only, at their host paths under `/host/root`. `HOST_PKG_DB` in `.env` names
the database folder (`/var/lib/dpkg` by default). `inventory.scan_rootfs` runs `trivy rootfs` on that
directory, so Trivy reads the dpkg, rpm or apk database itself.

- **`--distro`** tells Trivy the distribution and release, taken from `os-release` through
  `checks.parse_os`. Trivy doesn't recognise Debian, Ubuntu or Amazon Linux from `os-release` alone.
- **Only distributions in `parse_os`'s list are scanned.** For one it has no security data for,
  such as Fedora, Trivy reports no findings rather than an error, so the report says it wasn't
  checked instead.
- **The report gives the number of packages Trivy found;** none means `HOST_PKG_DB` names the wrong
  folder, and the report warns.
- **Not the whole host file system:** the scheduler also runs Claude Code, so it sees only what the
  scan needs.

### 5.2 Matching by name

Used for hand-written lists, the software list and unsupported systems. A package list from a system
checked by name is first read into names and versions (`checks.parse_package_text`): when its
distribution has reading rules (§6.6), each line is tried against them, in order, before the built-in
formats (`checks._FORMATS`). Its packages are then checked by their source package's name and their
version cut to upstream (`checks._upstream_items`, `_upstream_version`: an epoch, an apk `-rN` release,
anything from `~` on, a `_gitN` suffix and whatever follows the last `-` go, `_pN` becomes `pN`), kernel
modules and LuCI skipped. When nothing in such a list can be read, the error names the distribution's list
command, if it has one. `checks.resolve_product` returns the NVD products to check for a name:

1. **Name map** (`data/maps/name-map.json`, then must-fix's own shipped map, §5.3). If the name is
   mapped, those product IDs are used.
2. **VulnCheck's identification** (`checks._identify`, only with `VULNCHECK_PAID=true`):
   `/v3/identify` with the name and version, cached 12 hours. When that gets no answer and the name
   has several words, it's asked again with the first word as the vendor and the rest as the product
   ("Microsoft Office Professional Plus 2021"); sending the vendor with the whole name would turn
   exact matches into inferences. An `exact_match` answer is a primary candidate and an `inference`
   a secondary one, following VulnCheck's own confidence: an inference is its likely match rather
   than a certain one. These come first, then the search
   candidates below not already among them; a product search makes primary stays primary, so
   identification never checks a product less than search alone. With no answer or an error, search
   runs alone.
3. **Product search** (`products.candidates`) over the local NVD product index:
   - **Name variants**, most literal first: the name as given; without noise words such as
     "server" or "x64"; without package suffixes (`-full`, `-mbedtls`, `-utils`…); without a trailing
     number (`glib2` --> `glib`); without a `lib` prefix.
   - **Candidates** are all products whose title, vendor and product contain every word (prefix
     matches allowed: "postgres" matches "PostgreSQL", except for words of up to four characters,
     which must match whole: "jq" isn't jQuery, "make" isn't "Quiz Maker"), ranked by BM25 text score
     plus a bonus for established products (more versions in NVD): up to 5, then any further
     products named exactly like the query, 8 at most.
   - **Primary vs secondary.** These are *primary*: their CVEs are matched by version range even if
     NVD's dictionary doesn't list this exact version.
     - The top match.
     - A product whose vendor plus product make up the query ("Apache Solr" is `apache:solr`).
     - A product named exactly like the query, if its vendor appears in the query too, or NVD lists
       versions of it on the given version's release line. A renamed product keeps its line
       (`sun:jre` for "JRE 1.5"), while a namesake usually doesn't (`jenkins:git`, the Jenkins Git
       plugin, for "git 2.50").

     Others are *secondary*: they only count if NVD lists the exact version. This stops unrelated
     namesakes with other version schemes from matching through broad ranges.
   - **Deprecated products** bring their replacement (`deprecatedBy`) along.
4. **Declared products** (`checks._declared`), for the packages of a list from a distribution checked by
   name that has a plug-in or a data file (§6.6). `check_packages` gives the distribution of a list whose
   OS a plug-in names (`declared.distro_for_os`), and OpenWrt for a list it recognises by its `feeds/...`
   origins. The products the distribution's packagers declare for the package (OpenWrt's `PKG_CPE_ID`)
   that NVD's index has combine with what identification and search found as the distribution's `merge`
   says (§6.6, `declared.setting`):
   - **add**, the default: each declared product is a primary candidate, added when identification and
     search didn't find it, made primary when they had it as secondary. The coverage table's Match column
     then ends "declared by OpenWrt (25.12): facebook:zstandard".
   - **prefer**, OpenWrt's: as add, and every other primary candidate not named exactly like the package
     (`products.named_exactly`: `curl:curl` for curl) becomes secondary, counting only on its exact
     version, so a namesake search picked (the 7-Zip-zstd plug-in for OpenWrt's zstd) drops out. The Match
     column names the declared products, and ends "other guesses on their exact version only:
     mcmilk:7-zip-zstd".
   - **replace**: the declared products alone; the Match column says what they replaced.

   add is the default because it never takes a product away: a packager may declare one of several IDs
   NVD files a product's CVEs under (OpenWrt declares `haxx:libcurl` for curl, which NVD also files under
   `curl:curl`; prefer keeps those, being named like the package), and the data files are refreshed
   unattended. A package without a declaration is checked as without a plug-in, whatever the merge. A
   mapped name is checked as mapped, without declarations, and a list from a distribution Trivy supports
   never uses them, whatever a plug-in names (§5.1).
5. **A guessed name** (`checks._guess`), for a name the name map doesn't have, and only for
   hand-written names: `check_software`'s entries, the software list and `find_product`'s name. Package
   lists matched by name aren't guessed at (`check_packages` turns it off), because their names are
   package names, not typos. Each guess is the name's words with one change, made from the index's word
   tables (§6.4, `spelling.py`). They're tried in this order, and the first whose products, found as in
   steps 1 to 3 (a hand-written name has no distribution), include one a check would look up (a primary candidate, or a secondary one whose
   version NVD lists) is taken:
   - **Joining** two neighbouring words into a word NVD knows ("Open SSH" --> openssh), when the name
     as written has nothing to look up, or has no product it names exactly while the joined name does.
     When the name as written has something to look up, the joined name doesn't replace it and isn't a
     guessed name: its products are added to the name's own, and the coverage table's Match column ends
     "also as <joined name>". "Red Hat Enterprise Linux" as written finds the EUS, AUS and x86_64
     editions, and joined adds `redhat:enterprise_linux` (NVD writes the vendor `redhat`); "Elastic
     Search" finds Elastic App Search and Enterprise Search, and joined adds Elasticsearch. A join that
     adds nothing leaves the name as written.
   - **Splitting** a word NVD doesn't know into two words it knows, each of 3 letters or more
     ("GoogleChrome" --> google chrome), when the split name names a product exactly.
   - **Correcting typos:** each word of 5 letters or more that NVD doesn't know becomes the nearest
     word it does, at most two edits away for a word of 8 letters or more and one for a shorter one (an
     edit is a letter missing, extra or wrong, or two neighbouring letters swapped): the fewest edits,
     then the word most products use. The candidates are found by SymSpell's symmetric-delete method:
     words sharing a form, with letters deleted, of their first 7 letters.
   - **Splitting** as above, without needing the exact name.

   A product is named exactly when its product, or its vendor and product, are the name's words. With
   no guess, the name as written stands. Correction and splitting change only words NVD doesn't know,
   so a correctly spelt name is taken as a guessed name only when it finds nothing as written. An entry
   checked under a guessed name is reported apart, as an uncertain identification (§5.4).

Every candidate is then checked, rather than guessing one. A wrong namesake rarely has a CVE
affecting that exact version, and almost never an exploited one; the report shows which product
each CVE came from, so it can be recognised.

The coverage table's Match column says how sure the match is: "name map (...)" and "identify: <product>
(exact match)" are settled, "identify: <product> (inference)" and "search: <title>" are guesses.
An entry checked under a guessed name isn't in the coverage table: its uncertain identification says
what it was taken as. The MCP server's instructions tell desktop sessions that when a guessed entry
produced exploited CVEs, or an entry wasn't matched, they show the user `find_product`'s candidates,
ask which product is meant, and save the answer with `remember_product`; and to show the uncertain
identifications apart, each with what it was taken as, and ask the user to confirm them. Checks don't
stop to ask: the nightly run and the API have no user, and a skipped question must not hide a CVE.
`find_product` shows the products a check would use exactly as `resolve_product` finds them, a guessed
name included, with its search results for the guessed name.

`matching.product_cves(ref, allow_ranges)` then finds the CVEs:

- **Version in NVD's dictionary** (known locally from `products.has_version`): fetch the dictionary
  entries for that version (`cpes/2.0?cpeMatchString=`), including deprecated ones and their
  replacements, then the CVEs of each (`cves/2.0?cpeName=`).
- **Version not in the dictionary**, primary only: fetch every CVE of the product
  (`virtualMatchString`, up to 10,000) and evaluate each CVE's configurations locally against the
  version. Exact version entries, update fields (`9.3` + `p1`) and the four range bounds are
  supported.
- **Versions** are compared with missing trailing parts counted as zero (`0.58` = `0.58.0`), so a
  version given as a release line still falls inside ranges that start at `x.y.0`. When NVD's
  dictionary lists longer versions of that line (`0.58.1` and later), the entry's coverage result
  says it was read as `x.y.0` and asks for the full version (`products.has_sub_versions`).
- **Editions:** when a CVE lists a product for a default edition (`-`, open source, community) *and*
  a named one (enterprise, plus), the named edition's ranges only apply if the entry's name mentions
  it, or if the entry's version has the same leading number as the range (the same version scheme).
  Example: Metabase Enterprise is versioned 1.x, so its range "below 1.43.7.2" would otherwise
  catch open-source 0.58. SharePoint's Subscription Edition range "below 16.0.18526.20508" shares the
  16.x scheme, so it applies to a build like 16.0.18526.20425 whatever the name says. CVEs that only
  list named editions still apply.
- **"Version not applicable"** (`-`) entries with no range match every version (appliances, Windows editions).
- **Either way**, a CVE counts only if a configuration marks *this product* `vulnerable: true`. NVD
  also lists platforms with `vulnerable: false`; for example, "Linux kernel" appears under Adobe
  Flash bugs. VulnCheck's mirror doesn't support NVD's `isVulnerable` and version-range query
  parameters, so this filtering is done locally (`cve_affects`).
- **Exploited CVEs NVD hasn't analysed.** Both lookups above search NVD's product data
  (`configurations`), which many exploited CVEs, recent ones especially, don't have yet. Two other
  analyses cover some of them: VulnCheck's own (`vcConfigurations` in its mirror's records, paid
  data), which covers most, and Anchore's open one
  ([anchore/nvd-data-overrides](https://github.com/anchore/nvd-data-overrides), CC0, in NVD's
  format), which covers about a third as many. The nightly run keeps the records of all KEV CVEs
  in `data/cache/vulncheck-kev-cves.json` (`matching.refresh_kev_store`, §6.5), and for a checked
  product (dictionary, version ranges, or no CVEs in NVD) `product_cves` also evaluates, as above,
  the analysis of the ones NVD hasn't analysed: with `VULNCHECK_PAID=true` VulnCheck's where there is
  one and Anchore's otherwise, without it Anchore's. Both are made by analysts and aren't checked
  against NVD's dictionary, so they're used only where NVD has none. A fixed version from their
  ranges is marked `VulnCheck` or `Anchore`, and the coverage counts the CVEs from each.

Each finding row records `via <product ID>`. The coverage table shows every product checked and its
CVE count, with "by version range" where the version wasn't in the dictionary, and how many came
from VulnCheck's or Anchore's analysis.

### 5.3 The learned name map (Claude in the loop)

Search can't connect a name to an NVD product that's called something else: a FortiGate runs
**FortiOS**, `httpd` is **Apache HTTP Server**, `k8s` is **Kubernetes**. Instead of a large hard-coded
table, must-fix keeps a **learned map** that Claude fills in and the code uses before searching, plus a
short one of its own for the few cases search can't follow at all (the shipped map, below).

**File:** `data/maps/name-map.json`. Keys are normalised names: lower case, punctuation other than `+`, `.` and `#` turned into
spaces.

```json
{
 "fortigate": {"cpes": ["cpe:2.3:o:fortinet:fortios"], "by": "claude (desktop)", "date": "2026-11-30"},
 "httpd":     {"cpes": ["cpe:2.3:a:apache:http_server"], "by": "by hand", "date": "2026-12-02"}
}
```

**Who writes it:**

| Writer | How | `by` value |
|---|---|---|
| Claude in a desktop session | MCP tool `remember_product` | `claude (desktop)` |
| A person | `docker exec -w /app must-fix-scheduler python3 name_map.py set/remove/list`, or edit the JSON | `by hand` (or `NAME_MAP_BY`) with `set`; as written in the JSON |

A wrong entry is deleted with the MCP tool `forget_product` or with `name_map.py remove`.

**The shipped map.** must-fix also ships a short, hand-curated map of its own,
`mustfix/shipped-name-map.json` (in the image next to `name_map.py`), for names whose NVD products search
alone doesn't find: nginx, under four spellings ("nginx", "f5 nginx", "nginx open source", "f5 nginx open
source"), is checked as both `f5:nginx` and `f5:nginx_open_source`, the two IDs NVD files its CVEs under
without linking them; "wordpress" as `wordpress:wordpress` alone, rather than with the plugins named
after it. Its entries have the same form, by `must-fix`, plus `why`, the evidence for the entry. It's
read once per process and never written: `name_map.get` takes the installation's entry for a name
first, so an installation that disagrees with a shipped entry saves its own (`remember_product`,
`name_map.py set`); `forget_product` and `name_map.py remove` delete only the installation's entries.
`name_map.py list` shows the shipped entries an installation hasn't overridden, marked `shipped`.
Entries are added by hand, each when a real miss has been found and checked.

**Safeguards:**

- **Verified IDs.** `set_mapping` refuses any product ID that isn't in the local NVD product index,
  so a mistyped or invented ID can't be saved. Claude's choice can still be a judgement call, which
  is why mapped entries are labelled `name map (<by>, <date>)` in the report.
- **Safe writes.** Writes are atomic (temporary file, then rename) under a lock file, so a desktop
  session and `name_map.py` can't corrupt it.
- **Shared.** The map is used by every by-name path: the nightly software list, `check_software`,
  `check_packages` for unsupported systems, and `find_product`.

**The nightly flow, in detail.** After the report run, the skill tells Claude to:

1. Read `latest.json` and find software-list entries that are "not checked" for lack of a product,
   or that were matched to an obviously wrong product.
2. For each, use its own knowledge of NVD naming, plus `python3 /app/name_map.py search "<name>"
   <version>` to see what NVD has. Skip distribution-internal packages (OpenWrt's uci, ubus, fonts)
   and never guess. Skip entries checked under a guessed name (§5.2): only the user confirms those,
   from a desktop session.
3. Propose confident mappings in the action plan's Watch section: each entry's name and version,
   whether it wasn't checked or which product it was checked as, the product IDs, and the request
   that saves the mapping from Claude Code with `remember_product`. The nightly run saves nothing: a
   mapping changes every later check of its name, and a wrong or incomplete one saved unattended could
   report software with exploited CVEs as checked without any. So an admin saves it; until then the
   entry stays as it is, and each night's plan proposes it again. The scheduler checks every proposed
   product ID against NVD's product index (§4.1).

**Permissions.** The headless run may only use exactly what `scheduler.CLAUDE_TOOLS` allows:

```
Bash(python3 /app/must_fix.py *)  Bash(python3 /app/name_map.py search *)
Read(//data/reports/**)            Edit(//data/reports/**)
```

`--permission-prompts none` denies anything else silently. A compound command (`cd /app && …`,
pipes, loops, redirection) is denied unless every part is allowed. That's why SKILL.md insists on
one plain command per Bash call. If you add a script for the skill to use, add it to both `CLAUDE_TOOLS` and the skill's `allowed-tools`
front matter.

### 5.4 The report

`reporting.build_host_report` turns finding rows into action groups:

- **Grouping.** One group per OS package set (same target, installed version and fixability), per
  language package, or per product + installed version.
- **Fix version.** For each group, the version that fixes all of its CVEs: per CVE, the closest
  fixed version above the installed one; then the highest of those (`upgrade_target`). For products
  matched by name, a CVE's fixed versions are the `versionEndExcluding` bounds of the NVD ranges that
  cover the installed version (`_nvd_fixed`). NVD doesn't always give one: a range may give only
  `versionEndIncluding`, or list single versions. Then the vendor's own data in the record's
  `affected` section is used, but only in the standard CVE form ("unaffected" from version X, to `*`
  or to the end of a release line such as `2.426.*`); free-text forms are ignored. Jenkins gives its
  fixes this way; Fortinet and Atlassian don't. Each CVE records its source in `fixed_by` (`NVD`,
  `vendor`, or `VulnCheck` or `Anchore` for their ranges of a CVE NVD hasn't analysed, §5.2). A product's version is marked with its sources, e.g. "(NVD, vendor)", the CVEs without
  one are counted next to it, and "see vendor advisory" is shown when there's none at all.
- **Lists:**
  - `must_fix`: KEV CVEs with a fix, plus products matched by name
  - `exploited_no_fix`: KEV CVEs with no fix yet
  - `likely_exploited`: CVEs not on KEV whose EPSS score is at least `EPSS_THRESHOLD` (10%), any
    severity, with or without a fix, highest score first. It's an estimate, and the report says so.
    Without EPSS scores (no file could be downloaded) the list is empty and a warning says why.
  - `critical_not_exploited`: optional; CRITICAL CVEs with a fix that aren't on KEV or likely
  - `others`: optional (`check_software`'s `include_all`); every other CVE found, at most the
    `MAX_OTHER_CVES` (250) most severe
  - `uncertain`: the entries checked under a guessed name (§5.2), one group per entry, built as the
    groups above are, and in none of the other lists or counts: the entry's exploited CVEs (ordered as
    `must_fix`'s), those likely to be exploited and, when critical CVEs are listed, the critical ones,
    with the version that fixes them all; what the name was taken as (`guessed`), the NVD products that
    gave it CVEs, how many other CVEs were found, and its result. Its Markdown section, "Uncertain
    identifications", appears only when there is one, after the exploited sections, with one row per
    entry; its CVEs are in the table of every CVE. Claude's nightly plan words a guess's action as a
    condition ("If Log4jj is Apache Log4j: upgrade to ..."), and `cve_details` calls it an uncertain
    identification.
  - `named_exploited`: the findings Trivy names by a GHSA number, GitHub's advisory number, which it does when
    GitHub's advisory has no CVE alias, and whose advisory's title or description names a CVE on the KEV list.
    Trivy's template gives each finding the CVE IDs such an advisory's text names (`named_cves`, the last field of
    `inventory.TRIVY_TEMPLATE`), and each entry here has `names`, those on the KEV list. A CVE doesn't count when a
    finding of the same package and installed version has it as its own ID, being listed as exploited already. They
    aren't called exploited, and stay in the lists and counts they were in: an advisory's text names a CVE both when
    the package has that flaw and when it has only a similar one (an incomplete fix, a related bug), and the text
    can't tell the two apart, so the report gives the fact for the reader to check. Its Markdown is one sentence after
    the host's counts, only when there's an entry: "To check: these advisories name an exploited CVE, which may or may
    not be the same flaw: GHSA-... (<software> <installed>, fixed in <version>) names CVE-...". Claude's nightly plan
    puts them in its Watch section only, and `cve_details`' "Your machines" names a host's advisory rather than
    calling the host affected or not.
- **Order.** Exploited CVEs by the strength of the evidence: linked to ransomware and reported
  exploited in the `RECENT_DAYS` (90) days up to `reporting.today()` first (the KEV list's
  `last_report`; a CVE linked to ransomware without such a report is ordered by the rest of its
  evidence, because such a link predicts fewer attacks in the next 90 days than no link at all), then
  seen by VulnCheck's canaries (decoy systems; current attacks), then a ready-made attack tool (a
  Metasploit module or Nuclei template, with which anyone can attack it now), then the number of
  exploitation reports (which grows with a CVE's age and fame, hence after those), then public
  exploits, then severity and EPSS score. Groups by the same evidence, each taking its strongest among its CVEs, then
  severity and CVE count. The paid data (below) holds the free evidence too, so with it the order is
  the same (a ransomware family named also counts as linked to ransomware, and the attack tools come
  from the exploit intelligence), refined by the paid evidence among the CVEs the free evidence ranks
  equal: used by botnets, then when exploitation was last reported (the latest ransomware, botnet or
  threat-actor report, or the KEV list's `last_report`; most recent first), then the number of threat
  actors, then severity and EPSS score.
  The other lists have no such evidence: severity, then EPSS score; the likely-to-be-exploited list
  by EPSS score alone. In every list, groups with the Snap note (likely false positives) come last.
- **Exploitation.** In the must-fix tables each exploited CVE carries a short tag of that evidence,
  e.g. "CVE-2026-72898 (ransomware, seen by canaries, Nuclei, 102 reports)". The table of every CVE
  has an Exploitation column: for KEV CVEs the same evidence plus the public exploits and their kinds
  (initial access, local, info leak, client side, denial of service...), whether CISA lists it, and
  since when it's on VulnCheck KEV ("ransomware; VulnCheck canaries; Nuclei; 102 reports; 9 public
  exploits (info leak, initial access); CISA KEV; in VulnCheck KEV since 2026-08-06"); for any other
  CVE its EPSS score and percentile. With the paid data the tag is the same, since it gives what the
  order uses, and the Exploitation column adds VulnCheck's exploit intelligence: the ransomware
  families with their last report, the number of exploits with their maturity and whether one is
  commercial in place of the public exploits, and the botnets and number of threat actors, each with
  its last report ("ransomware: Rhysida (last 2026-11-29); VulnCheck canaries; Nuclei; 105 reports;
  13 exploits (weaponised, commercial); 1 threat actor (last 2026-10-28); CISA KEV; in VulnCheck KEV
  since 2026-08-06"). At most two names are shown per list, then "+N".
  A report that lists an exploited CVE says once, under its line on what "must fix" means, what these short
  words mean, for the data it used (`reporting.evidence_note`): with the free data, VulnCheck's canaries, the
  reports, and that Metasploit and Nuclei mean ready-to-run attack code free to download; with the paid data,
  the same, then "weaponised" and "commercial".
- **Paid VulnCheck data** (`VULNCHECK_PAID=true`, which needs a paid VulnCheck plan; off by
  default). `exploitation.paid_evidence` adds to a copy of each exploited CVE's KEV details its record from
  VulnCheck's exploit intelligence (`/v3/index/exploits?cve=`, one request per CVE, cached 12 hours;
  `attack_tools` from the sources of the exploits it lists, `metasploit` and `nuclei-templates`)
  and the names from VulnCheck's ransomware and botnet lists (daily backups, about 3 MB together,
  kept in `data/kev`; `cve_details` also reads the threat-actor list, about 4 MB). The host report's `vulncheck_data` is then `paid`, and the report's line
  about the KEV list says "with VulnCheck exploit intelligence" ("free data" otherwise), because the
  evidence reads differently: no threat actors means something only with the paid data. If the token
  can't reach the exploit intelligence, the first failed request ends the lookups and the report
  uses the free evidence, with a warning that starts "VULNCHECK_PAID is on, but this token can't
  reach"; a name list it can't reach only leaves its names out, with a similar warning.
- **EPSS scores.** `exploitation.epss_scores` downloads FIRST's daily file (about 400,000 CVEs, 3 MB) to
  `data/kev/epss_scores.csv.gz` when it's over a day old, and reads through it for the CVEs a report
  needs; holding it all in memory would take about 90 MB per process.
- **Ready-made attack tools.** Without `VULNCHECK_PAID`, `exploitation.attack_tools` downloads
  Metasploit's module metadata (`db/modules_metadata_base.json`, about 11.5 MB) and nuclei-templates'
  list of CVE templates (`cves.json`, about 2.5 MB) from GitHub when `data/kev/attack-tools.json` is
  missing or over a day old, and keeps in that file only which modules and templates name each CVE (a
  few hundred KB), not the downloads. Any Metasploit module whose references name the CVE counts, an
  exploit or a scanner, gatherer or post module, which finds or uses the flaw on many systems at once,
  and so does any Nuclei CVE template. `exploitation.free_evidence` adds to a copy of each exploited
  CVE's KEV details `attack_tools`: `Metasploit`, `Nuclei`, both or none. A failed download keeps the
  previous file, with a warning in the container log; with no file at all, the report warns that
  ready-made tools couldn't be picked out. With the paid data the lists are neither downloaded nor
  used: the exploit intelligence names the tools among each CVE's exploits (above).
- **Descriptions.** Each CVE carries a short `description`. For exploited CVEs it's the KEV name,
  which says what the flaw is; NVD's text can be vague, and can even call an exploited CVE
  "unexploited" (CVE-2023-22518). The KEV name is used only if it's about this software (a name can
  give a different product, or only the weakness); otherwise the finding's own title is used. For
  other CVEs it's Trivy's title for packages, or the first sentence of NVD's description for
  products matched by name, skipping an opening product blurb ("Redis is an in-memory database...").
  The tables show at most six CVE IDs per row; each host's section ends with a table of every CVE in
  them, with its own fixed versions. Its Software column names a group of OS packages by its
  shortest package name and a count ("nodejs +3"); the tables above give the full list.
  When an entry was checked as several NVD products (Confluence Server and Data Center), a CVE that
  affects only some of them names those ("Confluence (atlassian:confluence_data_center only)").
- **Not listed.** `counts.not_listed` counts, by severity, the CVEs found but in none of the lists
  (not exploited or likely, and not critical with a fix; with `include_all`, those beyond its
  limit; the uncertain identifications count their own; those in `named_exploited` count here too), and the report
  states it, so a CVE missing from the lists isn't mistaken for one that
  wasn't found.
- **Notes.** A built-in note flags Ubuntu "Snap transition" fixes, a common false positive for
  Firefox and Chromium installed from other repositories.

---

## 6. Data formats

### 6.1 dpkg inventory (API body, stored inventories)

```
format=dpkg-v1
host=web01
os_id=ubuntu
os_version=22.04
---
openssl<TAB>3.0.2-0ubuntu1.10<TAB>amd64<TAB><TAB>install ok installed
libssl3<TAB>3.0.2-0ubuntu1.10<TAB>amd64<TAB>openssl<TAB>install ok installed
```

The package lines are the output of
`dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${Source}\t${Status}\n'`.
Only lines whose status ends in `installed` count.

### 6.2 Software list

Any Markdown table with **Software** and **Version** columns and an optional **Match** column.
Match can be empty (match by name), an ecosystem (`pypi`, `npm`, `maven`, `golang`, …), a `pkg:` purl
or a `cpe:2.3:` product ID. See `software.example.md`.

### 6.3 Report JSON (`reports/latest.json`)

```
generated_at, kev{cves, file_time}, changes{host: {new, new_ids, resolved}}, errors[], files{md, json, latest_md}
hosts[]: host, source, os, inventory_time, scanned_at, epss_date, vulncheck_data (free|paid), warnings[],
         counts{findings, unique_cves, critical_fixable_cves, must_fix_actions, must_fix_cves, exploited_no_fix_cves,
                likely_exploited_cves, not_listed{SEVERITY: n}},
         must_fix[] / exploited_no_fix[] / likely_exploited[] / critical_not_exploited[] / others[]  (groups:
             kind os|lang|product, packages[], paths[] (incl. "via <cpe>"), installed, fixed, statuses[],
             ransomware, max_severity, note?, cves[{id, severity, fixed, fixed_by, description, name, ransomware,
             cisa_kev, date_added, canaries, exploitation_reports, public_exploits, exploit_types[], last_report, epss,
             epss_percentile, via[] (products only),
             exploited CVEs also: attack_tools[] (Metasploit, Nuclei),
             with paid data, exploited CVEs also: ransomware_families[], botnets[], last_ransomware,
             last_botnet, last_threat_actor, last_exploited, threat_actors, exploits, exploit_maturity, commercial_exploit,
             ...}]),
         uncertain[] (groups as above, plus guessed, products[], other_cves, result),
         named_exploited[] (groups as above, each CVE entry, a GHSA number, also with names[]: the KEV CVEs its
             advisory names),
         software_list[] {name, version, match, result, guessed},
         for the image of running containers (host "image <name>") also: container_image (the full reference),
             containers[] (their names), registry_digest (came from a registry: pull a newer one, else rebuild),
             java_checked (SCAN_CONTAINER_JAVA)
```

### 6.4 NVD product index (`data/cache/products.sqlite`)

| Table | Contents |
|---|---|
| `products` | One row per product: `id`, `part`, `vendor`, `product`, `title` (shortest English title with the version stripped), `nversions`, `deprecated` (1 if every entry is deprecated), `replaced_by` (most common `deprecatedBy` product) |
| `versions` | `product_id`, `version` (lower case; for entries with an update field, both `9.3` and `9.3p1`) |
| `products_fts` | Contentless FTS5 table over title, vendor and product (underscores become spaces) |
| `words` | `word`, `products`: each word of the products' titles, vendors and products (runs of lower-case letters and digits), with how many products use it |
| `word_deletes` | `form`, `word`: for each word of 4 letters or more that isn't a number, its first 7 letters and every form of them with one letter deleted, and with two for words of 6 letters or more, keyed by the form; for typo correction (§5.2) |

Built from `https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz` (85 MB, about 2.5 million
entries, about 155,000 products). It's rebuilt when older than 7 days or without the word tables:
- by the scheduler before a software-list run that needs it
- in the background by the MCP server, which keeps serving the old index meanwhile

A lock file (`products.lock`) stops two containers building it at once.

### 6.5 KEV CVE records (`data/cache/vulncheck-kev-cves.json`)

For matching exploited CVEs NVD hasn't analysed (§5.2). One JSON object, keyed by CVE ID:

```
{"CVE-2026-129289": {"fetched": <Unix time>, "analysed": false,
                     "record": {id, vcConfigurations, metrics, descriptions, affected, anchore}},
 "CVE-2021-44228":  {"fetched": <Unix time>, "analysed": true}}
```

`analysed` says whether NVD's record has `configurations`; only unanalysed CVEs keep a `record`.
`anchore` holds Anchore's configurations, `[]` when it has none, and is missing when Anchore couldn't
be asked. `matching.refresh_kev_store`, run by `must_fix.py` before it scans on any token, fetches each
KEV CVE it lacks (`cves/2.0?cveId=` from VulnCheck's free mirror, and Anchore's file for an
unanalysed one; six at a time, so the first fill takes several minutes), and again each unanalysed one
after 7 days or while its Anchore answer is missing. It writes the file atomically, under the lock file `vulncheck-kev-cves.lock`. The
MCP server and the API only read it.

### 6.6 Plug-ins and packagers' declarations (`plugins.json`, `data/cache/declared-<distribution>.json`)

A distribution checked by name (an OS Trivy has no security data for) can have a **plug-in**: an entry in
a registry that gives must-fix up to three things. A program that reports the NVD product the
distribution's packagers declare for each of its packages, which checks of its lists use (§5.2); the
command that lists its installed packages (the **list command**), which the MCP server names to its
clients (`get_upload_url`, §4.3); and **reading rules**, regular expressions with which must-fix itself
reads that command's output. So a new system takes a plug-in, not a change to must-fix's code, and no
plug-in program ever reads a user's list. must-fix ships OpenWrt's, which has all three.

**The registries,** `plugins.json`: must-fix's own in the image (`mustfix/plugins/plugins.json`), and an
installation's own in its plug-in folder (`PLUGINS_DIR`, default `./plugins`, mounted read-only at
`/plugins` into the scheduler only), whose entries add to or replace the shipped ones. An entry, keyed by
the distribution's name (letters, digits and hyphens):

```json
{"openwrt": {"os": ["openwrt"],
             "command": ["python3", "/app/plugins/openwrt/declarations.py"],
             "runs": [["openwrt/openwrt", "package/"], ["openwrt/packages"], ["openwrt/routing"],
                      ["openwrt/telephony"], ["openwrt/video"]],
             "list_command": "apk list -I",
             "lines": ["^(?P<name>\\S+)-(?P<version>\\d\\S*)\\s+\\S+\\s+\\{(?:[^}\\s]*/)?(?P<source>[^}/\\s]+)\\}.*\\[installed"],
             "merge": "prefer"}}
```

`os` holds the OS names, in lower case, that a list's OS starts with when it's from this distribution;
`command` the program, which must exist inside the scheduler's container; `runs` one argument list per
run, appended to the command; `list_command` the list command, one line of printable characters, at most
300; `lines` at most 10 reading rules, in Python's `re` syntax, each naming the parts `name` and `version`
and, where the line gives it, `source`, the source package; `merge` how its declared products combine with
what identification and search find (§5.2): `add` (the default), `prefer` or `replace`. An entry needs `os`
and at least one of a program (`command` with `runs`), `list_command` and `lines`. An entry of another form,
with a rule that doesn't compile or doesn't name both parts, or with another `merge`, is refused, and
logged.

A reading rule is tried against a line from its start (`re.match`), only on lines of at most 1,000
characters, and the first that matches gives the package: its name, its version, its source package (or
else its name). OpenWrt's reads an `apk list -I` line as the built-in layout does: the name is everything
before the last hyphen that a digit follows, the version the rest, the source package the origin's last
part. A list given with its OS is read with its distribution's rules, and so is an OpenWrt list recognised
by its `feeds/` origins; a list from an OS Trivy supports never is, whatever a plug-in names.

**The contract** a plug-in's program keeps (stated in full in `plugins/openwrt/declarations.py`): run with
a run's arguments, it prints one JSON object, `{"release": <label>, "packages": {<package name, as the
distribution's package lists give it>: [<product IDs>]}}`, at least one package and at most 10 IDs each,
and exits 0. Anything else is a failed run, with the last line it wrote on standard error as the reason.
`declared.refresh` runs each run in a process group of its own, with the scheduler's environment, and
kills the group after 600 seconds (`declared.TIME_LIMIT`) or 64 MB of output; it cuts each ID to
`cpe:2.3:<part>:<vendor>:<product>`. A failed run keeps its previous result. Each run is logged as
`declared: <distribution> <arguments>: release <label>, <N> packages`, with the last line the program
wrote on standard error, or as `failed: <reason>`.

OpenWrt's program reads the `PKG_CPE_ID` of every package's Makefile in one of OpenWrt's repositories, on
its latest release branch (`openwrt-NN.NN`, found through GitHub's API), whose tarball it reads as it
streams; the package is the Makefile's directory, the source package an `apk list` line's origin ends in.
A release's declarations describe the packages that release ships, so the latest release branch is read
rather than the default branch, and a new release is picked up without a change to the registry.

**The data file,** written atomically by the scheduler, one per distribution, which the MCP server and the
API only read:

```
{"distro": "openwrt", "os": ["openwrt"], "list_command": "apk list -I", "lines": [<its rule>], "merge": "prefer",
 "refreshed": <ISO time>,
 "runs": {"openwrt/packages": {"release": "25.12", "at": <ISO time>,
                              "packages": {"zstd": ["cpe:2.3:a:facebook:zstandard"], ...},
                              "error": <why the last run failed, only when it did>}, ...}}
```

The IDs are kept as the program gave them, cut to product IDs; `declared.products_for` uses only those
NVD's index has. A person may write a data file by hand for a distribution without a plug-in, in the same
form. A shipped plug-in's folder also holds a `baseline.json` in that form, written by `python3 declared.py
baseline <distribution>`, which serves until the scheduler's first refresh writes the data file.
A data file copies `os`, `list_command` (`""` without one), `lines` (`[]` without any) and `merge`
(`"add"` without one) from the entry; a distribution without a program gets one with no runs. `declared.ensure`, which the scheduler runs before
each nightly report, refreshes a distribution whose data file is missing or was refreshed more than 7 days
ago, and writes an entry's changed `os`, `list_command`, `lines` or `merge` into a data file that isn't due,
without running the program. A rule in a hand-written data file that doesn't compile or doesn't name both
parts is left out.

---

## 7. External services and limits

| Service | Used for | Volume | Limits / notes |
|---|---|---|---|
| VulnCheck API `/v3/backup/vulncheck-kev` | KEV list | ~2 MB every 12 h | Needs `VULNCHECK_API_TOKEN` (free Community account works) |
| VulnCheck NVD 2.0 mirror `/rest/json/{cves,cpes}/2.0` | Matching by name | 1–3 requests per product, cached 12 h. Also every KEV CVE's record once (several thousand requests the first night), then new KEV CVEs and weekly re-checks of unanalysed ones | Community: 1,000 requests/minute per token, HTTP 429 beyond, no rate headers. must-fix throttles to ~600/min **per process**; the MCP server and scheduler throttle separately |
| NIST NVD CPE feed | Product index | 85 MB weekly | Static file, not the rate-limited NVD API |
| Trivy DB (ghcr.io) | Package matching | ~146 MB about daily | Fetched only by `trivy-server` |
| Distro package indexes | Source package names | 1–17 MB per file, cached 1 day | Only when a list lacks source names. Each of a mirror's addresses, and each wait for data, gets `INDEX_TIMEOUT_SECONDS` (default 10); an index that doesn't arrive in time is skipped and the check warns (§5.1) |
| FIRST EPSS (`epss.empiricalsecurity.com`) | Likely-to-be-exploited list, EPSS scores | 3 MB daily | Free, no key; FIRST asks for credit. A failed download keeps the cached copy |
| Metasploit's module metadata and nuclei-templates' list of CVE templates (`raw.githubusercontent.com`) | Ready-made attack tools in the free evidence (§5.4) | About 14 MB daily | Only without `VULNCHECK_PAID`, and only when a report has an exploited CVE or `cve_details` is used. Open data (BSD-3-Clause and MIT), no key; nothing is sent but the requests. A failed download keeps the cached copy |
| The mail server `SMTP_HOST` (optional) | The nightly email | One email a night, the report attached | TLS only, the certificate verified; an account's login when `SMTP_USER` is set |
| VulnCheck exploit intelligence `/v3/index/exploits?cve=` | Paid evidence (`VULNCHECK_PAID`) | One request per exploited CVE in a report, cached 12 h | Paid plan; same throttle as the NVD mirror |
| Anchore's NVD additions (`raw.githubusercontent.com/anchore/nvd-data-overrides`) | Product data for KEV CVEs NVD hasn't analysed | One small file per unanalysed KEV CVE, once (most "not found"), then weekly re-checks | Open data (CC0), no key; only CVE IDs are sent. An answer that fails is asked again next night |
| VulnCheck `/v3/identify` | Matching by name (`VULNCHECK_PAID`) | One request per name not in the name map, two when the first gets no answer; cached 12 h | Paid plan; same throttle |
| GitHub: OpenWrt's repositories (`api.github.com`, `codeload.github.com`) | Packagers' declarations (OpenWrt's plug-in, §6.6) | Weekly: each of five repositories' branch list and its latest release branch's tarball, about 30 MB in all | Unauthenticated: GitHub allows 60 API requests an hour per address. Nothing is sent but the requests |
| VulnCheck `/v3/backup/ransomware`, `/v3/backup/botnets`, `/v3/backup/threat-actors` | Ransomware family and botnet names (`VULNCHECK_PAID`); threat actor names, for `cve_details` only | ~3 MB daily; ~4 MB daily once `cve_details` is used | Paid plan. A failed download keeps the cached copy |
| Trivy's Java database (`mirror.gcr.io/aquasec/trivy-java-db`, else `ghcr.io/aquasecurity/trivy-java-db`) | Naming the Java archives in the images of running containers (`SCAN_CONTAINER_JAVA`) | About 1 GB, at most once every `JAVA_DB_REFRESH_DAYS` days (90), when Trivy next analyses a new or changed image with it | Fetched by the scheduler's Trivy client, only with `SCAN_CONTAINER_JAVA=true`; nothing is sent but the requests |

Paid VulnCheck endpoints return HTTP 402 on Community tokens. must-fix uses only the exploit
intelligence, the ransomware and botnet lists and `/v3/identify`, and only with
`VULNCHECK_PAID=true`; `/v3/purl`, `/v3/cpe` and the advisory indices aren't used. With
`VULNCHECK_PAID=true` it also reads VulnCheck's own analysis (`vcConfigurations`) from the NVD
mirror's records of KEV CVEs. must-fix treats that analysis as paid data: the free Community plan
offers only the data the free behaviour already uses. Without it, Anchore's open analysis covers
about a third as many of those CVEs.

---

## 8. Operating it

**Deploy or update code** (run in the project folder). Each build replaces `must-fix:local` and
orphans the previous image, so remove that afterwards.

```bash
OLD=$(docker image inspect --format '{{.Id}}' must-fix:local)
docker compose build -q && docker compose up -d
docker ps -q --filter ancestor=$OLD    # must print nothing
docker rmi "$OLD"                      # remove only that exact image
```

Don't use `docker image prune` or similar broad commands on a shared host.
`ghcr.io/aquasecurity/trivy:<none>` shows as untagged because it's pinned by digest; it's in use.

**Run now:** `docker compose exec scheduler python3 /app/scheduler.py --now` (report plus Claude),
or `docker exec must-fix-scheduler python3 /app/must_fix.py` (report only, leaves the plan
placeholder).

**Logs:**

| Service | Shows |
|---|---|
| `docker logs must-fix-scheduler` | Runs, the plug-ins' runs (`declared:`), the Claude step and the email (`report emailed to`, or a warning saying why not) |
| `docker logs must-fix-mcp` | Every tool call and upload, with the user's email, the address it came from (`<email> from <address>`) and its key arguments, every refused request, with its source address (`auth failed from`), every connection closed for a slow request's headers or body (`closed a slow connection from`), every ban (`banned`), each time an address reaches the connection limit (`too many connections from`), and every check or upload refused because the server is busy with other scans (`refused, server busy`); never tokens or list contents |
| `docker logs must-fix-api` | Submissions, every connection closed for a slow request's headers or body (`closed a slow connection from`), each time an address reaches the connection limit (`too many connections from`), and each connection that failed, such as a client that went away before its answer or one without TLS 1.3 (`connection error from`, one line, `api.Server.handle_error`) |
| `docker logs must-fix-trivy-server` | Mostly quiet |
| `docker logs must-fix-docker-proxy` | Every request to Docker's API through the proxy, with its status: 403 for one its rules refuse |

**Wrappers:** the scripts in `bin/` run the commonest commands from the host, from any folder, each a
single `docker compose` command: `add-user`, `list-users`, `reissue-token` and `revoke-user` (`users.py`),
`run-now` (`scheduler.py --now`), `run-report-only` (`must_fix.py`), `name-map` (`name_map.py`),
`banned-addresses` (`bans.py history`), `caller-addresses` (the mcp container's log: each user's addresses, by
how many tool calls and uploads came from each) and `refresh-plugins` (`declared.py refresh`).

**Name map:** `docker exec -w /app must-fix-scheduler python3 name_map.py list` (or `set` / `remove`);
`list` also shows must-fix's own shipped entries, which `remove` can't delete.

**Plug-ins:** `docker exec must-fix-scheduler python3 /app/declared.py refresh` runs every plug-in now,
and logs each run; otherwise they run weekly, before the nightly report (§6.6). An installation's own go
in its plug-in folder (`PLUGINS_DIR`, §9). After changing a plug-in's entry or program, run `refresh`;
after changing `PLUGINS_DIR` itself, `docker compose up -d`. What each setting of a plug-in's `merge` would do
to a sample list: `docker exec must-fix-scheduler python3 /app/plugin_compare.py <distribution> [<list file> | -]
[--cves]` (§9).

**Gotchas:**

- **Editing the software list.** It's a single-file bind mount; an editor that saves by replacing
  the file leaves the container on the old version. Edit in place, or run `docker compose restart
  scheduler`.
- **Read-only containers.** Anything a process writes must go to `/data` or `/tmp`. Claude Code's
  `HOME` is `/tmp/home`, in the scheduler's in-memory `/tmp`; Claude Code deletes its own
  transcripts there after 30 days (its `cleanupPeriodDays` default), so that stays bounded.
- **Logs and reports.** must-fix writes no log files: every service logs to standard output, and how
  much of it Docker keeps is set in Docker's configuration, so the log goes with the container when a
  deployment recreates it. The record of bans (`data/bans/history.jsonl`, §2) is the one exception, a
  record rather than a log: `docker compose exec mcp python3 /app/bans.py history`. `must_fix.py` keeps the dated reports of
  the last `REPORT_KEEP_DAYS` days (default 7; 0 keeps all) and always `latest.md` and `latest.json`.
- **Container names after `up -d`.** Compose can leave a recreated container with a temporary name
  (`<id>_must-fix-api`), which breaks `docker exec must-fix-scheduler …`. Check `docker compose ps`,
  and fix one with `docker rename <container ID> <name>`.
- **HTTPS settings.** A renewed certificate needs nothing (§2), but changing `TLS_DIR`, `TLS_CERT` or
  `TLS_KEY`, or adding a certificate where there was none, takes `docker compose up -d`. Recreating
  the MCP container drops its pending upload links, which live in memory.
- **The optional services and host networking.** Turning the API or the Docker proxy on or off
  (`COMPOSE_PROFILES`) or host networking (`COMPOSE_FILE`) in `.env` takes `docker compose up -d`.
  Turning one off doesn't remove its running container: `docker compose --profile api rm -s -f api`, or
  `docker compose --profile containers rm -s -f docker-proxy`, does. With `SCAN_CONTAINERS` on and the
  proxy not running, the report has an error line naming its socket file instead of the images.

---

## 9. Extending

- **A new package-list format:** add a `(name, family, regex)` entry to `checks._FORMATS` (order
  matters: more specific first) and a branch in `_os_package`. Validate against a real image.
- **A new distribution with Trivy support:** add aliases in `_OS_ALIASES` (mapping to the family
  name Trivy reports for an image of it), the family in `OS_FAMILY`, and if its tools lack source
  names, an index source in `_index_sources`. For RPM, check the package-URL namespace in Trivy's
  own CycloneDX for an image (`os_packages_sbom`). Validate both the host scan and a pasted list
  against `trivy image` on the same official image.
- **A new distribution checked by name** (an OS Trivy has no security data for): a plug-in (§6.6), an
  entry in the plug-in folder's `plugins.json` (`PLUGINS_DIR`, which the scheduler sees as `/plugins`)
  with its OS names and any of a program that reports its packagers' declarations (`command` and `runs`;
  put the program in the folder), its list command (`list_command`) and reading rules for that command's
  output (`lines`). OpenWrt's entry (`mustfix/plugins/plugins.json`) is the example to copy, with all three;
  its program's docstring (`mustfix/plugins/openwrt/declarations.py`) states the contract in full. A reading
  rule reads one line as one package: it ends with `$` unless what follows the version doesn't matter, names
  `name` and `version` (and `source` where the line gives it), and nests no repetition inside another
  (`(\S+)*`), since must-fix applies it to whatever a user sends. must-fix cuts the version to upstream
  itself (§5.2), so a rule leaves out only what that doesn't know, such as FreeBSD's `_1` and `,1`. A list
  that isn't one package per line (JSON, records over several lines) can't be read by rules: such a system
  sends an SBOM. Its `merge`: `add` when the packagers' declarations may miss some of a product's IDs or
  search finds the right products anyway; `prefer` when search's guesses for packages with a declaration are
  often namesakes; `replace` when search does more harm than good on that system. `plugin_compare.py` shows
  what each setting would do to a sample list, by default the plug-in folder's `sample-list.txt`. It sorts
  search's guesses beyond the declared products into three groups: an other name (usually another project,
  which `add` keeps checking), the same product name as a declared one (possibly an older ID of the same
  software) and named like the package; and it counts how many of each every setting, `add` included, still
  checks. Then, for `prefer` and `replace`, how many packages each changes and each product it stops checking,
  with NVD's title and group, and what looking the CVEs up would cost; with `--cves`, the same counts in CVEs,
  exploited ones counted apart, and the CVEs each setting would lose. It ends with how to choose, from what
  it showed.
  It decides nothing. It resolves names by search alone and leaves the installation's own name map out, as
  on a new installation, so without `--cves` it makes no VulnCheck request. A distribution whose
  declarations come from no program gets a data file written by hand
  instead (`data/cache/declared-<distribution>.json`, same form). Its OS names mustn't be those of a
  distribution Trivy supports: a list from one goes to Trivy and never uses declarations or reading rules. A
  plug-in folder may also hold a `sample-list.txt`, a package list from a machine of that distribution, to
  try the plug-in on. A plug-in runs with the scheduler's access, its tokens included, so install one only
  if you trust it as you trust must-fix itself.
- **A new MCP tool:** add a decorated function in `mcp_server.py`.
  - Keep blocking work in `anyio.to_thread.run_sync`.
  - Log the call.
  - Mention it in `INSTRUCTIONS`, which must stay under ~4,000 characters (Claude Code's limit).
- **A new script for the nightly skill:** allow it in `scheduler.CLAUDE_TOOLS` *and* in SKILL.md's
  `allowed-tools`.
- **Upgrading pinned versions:** Trivy (check advisories; 0.69.4–0.69.6 were malicious in March
  2026), the Python base image and Node image digests, `MCP_SDK_VERSION`, `CLAUDE_CODE_VERSION`, and
  the Docker proxy's image (`tecnativa/docker-socket-proxy`): compare the new image's
  `/usr/local/etc/haproxy/haproxy.cfg.template` with `docker-proxy/haproxy.cfg.template`, which must stay
  the same but for the containers rule (`^(/v[\d\.]+)?/containers/json$`), and carry its other changes
  over. A
  version at least two weeks old has had time for such a problem to come to light.

---

## 10. Known gaps

- **Brand names.** Ones whose NVD product is named differently depend on the name map. Until Claude
  or a person maps them, they show as unmatched or matched to a namesake. The report makes this
  visible.
- **Package names.** Short or generic package names still match namesakes where no rule can tell:
  a version far below the product's own (libmariadb 3.4.8 --> the MariaDB server), a source
  package named after a product (nginx-util 1.7 --> nginx), or a name that only the name map can
  resolve (`python3`, `sqlite3`, `libpam`, `zstd`; OpenWrt's `libc`, whose origin is `toolchain`). In
  OpenWrt's lists, the product OpenWrt's packagers declare for a package is checked too (those four have
  one), and a guess not named like the package counts only on its exact version (`prefer`), so most
  namesakes drop out; a wrong product OpenWrt itself declares stays (`mariadb:mariadb`, the server, for the
  client library libmariadb).
- **Dictionary lookup.** Looking a version's CVEs up by its dictionary entry (`cpeName`) doesn't
  return those whose NVD entries carry an edition (`open_source`, `lts`) or a `-` version (e.g. 2 of
  nginx 1.18.0's 6 CVEs).
- **OpenWrt.** OpenWrt-internal packages (uci, ubus, luci, netifd) have no NVD entries, and fixes
  OpenWrt backports are invisible to matching by name. Its declarations come from the latest release
  branch only, so a package an older release ships under another product or name gets none. OpenWrt
  24.10 and earlier list their packages with `opkg list-installed`, which neither the built-in formats nor
  OpenWrt's plug-in read.
- **Not covered:** Windows and Office patch levels (they would need Microsoft's MSRC API).
- **Repology** isn't used: it maps package names to projects but exposes no NVD product IDs or CVE
  IDs, and is rate-limited to 1 request a second.
- **What more paid VulnCheck data could add:** vendor fixed versions for products where NVD's ranges
  give none. Its exploit intelligence (§5.4), its analysis of exploited CVEs NVD hasn't analysed and
  `/v3/identify` (§5.2) are used with `VULNCHECK_PAID`.
- **Throttling** is per process, so heavy concurrent use of the MCP server during the nightly run
  could approach VulnCheck's limit; 429s are retried.

---

## 11. Design properties

These hold throughout must-fix, each for the reason given.

- **Distro packages are matched only by Trivy.** A package from a distribution Trivy supports never
  goes through matching by name, because only the distribution's own security data recognises
  backported fixes (§5.1). Lists from other systems are matched by name, and their report says that
  backported fixes aren't visible.
- **"Exploited" means on the VulnCheck KEV list.** EPSS only ever marks a CVE as likely to be
  exploited, in a tier of its own.
- **Paid VulnCheck evidence adds to the free evidence.** The paid data holds the free data, so with
  `VULNCHECK_PAID` the order is the free one refined by the paid evidence, the tag after each CVE in
  the must-fix tables is the same, since it gives what the order uses, and the Exploitation column
  adds the paid details; it adds no sections or columns, and the report's line about the KEV list
  says which data was used.
- **Reports stay short.** must-fix exists to cut the flood of vulnerability data down to what must be
  patched now: a report lists what's exploited, likely to be exploited or critical with a fix, counts
  the rest, and gives long detail only on request (`include_all`).
- **Reports lead with the real fixes.** Groups are ordered by the strength of the exploitation
  evidence, and groups with the Snap note, which are likely false positives, come last in every
  list (`reporting._group_findings`).
- **A guessed identification is never presented as certain.** A misspelt or misspaced name is guessed
  only for hand-written lists; the guess is reported in its own section, with what the name was taken
  as, outside every other list and count, and wherever else it appears (Claude's plan, desktop
  answers, `cve_details`, `find_product`) it is worded as a guess.
- **A finding is called exploited only when its own ID is on the KEV list.** A finding Trivy names by a GHSA
  number, whose advisory's text names an exploited CVE, is reported as naming it, for the reader to check, and
  stays where it was in the lists and counts (`named_exploited`, §5.4), because the text can't tell the same flaw
  from a similar one; Claude's plan and `cve_details` word it the same way.
- **A correctly spelt name keeps what it finds as written.** It's taken as a guessed name only when it
  finds nothing as written; otherwise a product found by joining two of its words, when only the joined
  name names it exactly, is checked as well, and the coverage table says so. Typo correction and
  splitting touch only words NVD doesn't know.
- **must-fix works with a free VulnCheck plan.** A free Community token runs every check; what needs
  a paid plan is used when `VULNCHECK_PAID` is on, and falls back to the free behaviour when the
  token's plan lacks it.
- **MCP output stays within Claude Code's limits:** the server's `INSTRUCTIONS` under about 4,000
  characters, and a tool result under 200,000 (`RESULT_META`, `reporting.MAX_OTHER_CVES`).
- **MCP requests need a user's token, API requests the LAN token,** each compared in constant time
  (a user's by its hash). The exceptions are `/health`, which the MCP server answers only for the
  machine itself, and `/upload/<ticket>`, which needs the live single-use ticket a token-checked MCP
  call issued. Everything else gets the MCP server's bare 401, which names neither must-fix nor what
  it expects.
- **Only admins see the server's own machines or change the name map.** `get_host_report`,
  `remember_product`, `forget_product` and the "Your machines" section of `cve_details` are refused,
  or left out, for the `user` role.
- **Only the MCP server and the optional API publish ports,** and they serve HTTPS, with the profile
  in `tls.context`, once a certificate is configured (§2). The Trivy server, which takes the LAN token
  as its own, is reached only on Compose's internal network, and with host networking only on
  127.0.0.1.
- **Bans and the connection limit act before TLS and never touch the machine itself or Docker's
  gateway.** A banned address's connection, and one beyond its address's connection limit, is reset
  as the MCP server's listening socket accepts it (`bans.listeners`), and one beyond the limit on the
  API as the API accepts it (`api.Server.verify_request`), before any TLS or HTTP; the machine itself,
  where the health checks come from, and the default gateway are never banned or limited.
- **Input from the LAN is checked before it's used.** A host name becomes a file name only once
  `inventory.HOST_RE` accepts it.
- **Logs never hold tokens or the contents of submitted lists.** They record requests and tool calls
  with their key arguments, the MCP user's email and the address a tool call or upload came from, and the
  source address of a refused request, of a
  connection closed or reset as too slow or one too many, or of one that failed.
- **Containers are hardened.** Every service runs with a read-only root filesystem, `cap_drop: [ALL]`,
  `no-new-privileges` and a tmpfs `/tmp` (`x-hardening` in `docker-compose.yml`). The Docker socket is
  never mounted into must-fix's own containers, because access to it is root on the host; only the
  optional Docker proxy has it, read-only.
- **The Docker proxy only reads the list of running containers and the images.** Its rules
  (`docker-proxy/haproxy.cfg.template`, the image's own but for the containers rule) allow GET only, and
  only `/containers/json`, the images, `/_ping` and `/version`; it has no network and listens only on a
  socket file in a volume that only it and the scheduler mount; and it runs only with the Compose
  profile `containers` (§2).
- **Blocking work in an MCP tool runs in a worker thread** (`anyio.to_thread.run_sync`), so one slow
  check doesn't hold up every other client.
- **Each server runs at most its own number of package-list scans at once** (`API_CONCURRENT_SCANS`,
  `MCP_CONCURRENT_SCANS`), and its container's memory limit leaves room for that many of the largest
  lists at once, so that a burst of large lists can't get the server stopped.
- **The nightly email goes over TLS only, to a verified server.** `mailer.py` never sends without TLS
  (STARTTLS must be offered, or TLS from the start on port 465) and verifies the server's
  certificate, because the report lists the machines' weaknesses; when it can't, the email isn't
  sent and the log says why.
- **The nightly Claude Code run can use only what `scheduler.CLAUDE_TOOLS` lists** (§5.3), and a
  script the skill runs is listed both there and in `SKILL.md`'s `allowed-tools`.
- **The nightly run never changes the name map.** Its Claude Code run may search NVD's products but
  not save a mapping (`scheduler.CLAUDE_TOOLS`); it proposes one in the plan, with its product IDs,
  and an admin saves it (`remember_product`), because a mapping changes every later check of its name,
  and a wrong or incomplete one saved unattended can report software with exploited CVEs as checked
  without any.
- **Claude's nightly plan is checked against its report,** because it's the one part of a report
  that Claude writes rather than code. Every CVE ID, version and host heading in it must be in the
  report's JSON, and every product ID it proposes in NVD's product index; its first line, which
  `scheduler.check_plan` writes, says it was checked or names what the report doesn't have and the
  proposed products NVD doesn't have (§4.1). A plan with gaps is kept, never dropped.
- **The name map holds only verified product IDs.** It's written only through
  `name_map.set_mapping`, which refuses an ID that isn't in the local NVD product index, and is
  replaced atomically under a lock, as `name_map.remove` also does. Every product ID in must-fix's own
  shipped map is in the product index too, and each of its entries carries its evidence.
- **A packager's declaration takes away from a check only when its plug-in's entry says so:** by default
  (`add`) its product is checked as a primary candidate next to what identification and search find;
  `prefer` lets their guesses not named like the package count only on their exact version; `replace`
  checks the declared products in place of the guesses (`checks._declared`, §5.2). Only products NVD's index
  has count, and a mapped name is checked as mapped.
- **Plug-in programs run only in the scheduler, from places no container can write, and never on a
  user's list:** the shipped ones in the image, an installation's in its plug-in folder, mounted
  read-only into the scheduler alone; the MCP server and the API only read the data files (§6.6). A
  user's list is read by must-fix itself, with the plug-in's reading rules, which are data, and an OS Trivy
  supports never uses them.
- **Each module has one job,** as §3's code map lists; `core.py` holds only what several modules
  share, and must-fix's modules don't import each other in a cycle.
