# must-fix

**The vulnerabilities you actually need to fix: in a nightly report, and on demand from Claude Code.**

Vulnerability scanners report thousands of CVEs for a typical machine, most of them never exploited.
must-fix keeps only the ones that affect software you have **and** that attackers are known to be
exploiting, according to [VulnCheck KEV](https://vulncheck.com/kev), plus the few that are likely to be
exploited soon, and turns them into concrete actions such as "install the new kernel and reboot" or
"upgrade log4j-core to 2.17.1".

You use it in two ways:

- **Every night, on its own.** It checks the machine it runs on (every package its package manager
  installed), a software list you keep in a Markdown file for software the package manager doesn't
  install (appliances, self-hosted apps, libraries), the other machines on your network that send
  their package lists to its optional API and, if you turn it on, the images of the Docker containers
  running on it. Claude writes a short, prioritised action plan at the top of the report, and the
  report can be emailed to you.
- **On demand, from Claude Code.** must-fix is an MCP server that you and your team use from Claude
  Code, each person with their own token. Paste or upload any machine's package list (apt, dpkg, rpm,
  apk, pip, npm, even an OpenWrt router's), or just say what you run in your own words, slips
  included: "what must I patch: nginx 1.18, FortiOS 7.2.4, Log4jj 2.14.1". You get a must-fix report
  back. You can also ask how serious a CVE is and what happens if you don't patch it, and admins can
  ask which of the machines in the nightly report have it or read that report.

---

## What differentiates must-fix

must-fix takes software however you have it: a package list from apt, dpkg, rpm or apk, even from
systems vulnerability scanners don't support, such as OpenWrt routers, or names typed by hand. Slips in
those don't leave gaps: a misspelt or misspaced name is recognised, checked and shown apart as a guess
to confirm, rather than silently left unchecked or checked as some other product. Distribution packages
are matched exactly against the distribution's own security data, so fixes it backported count;
anything else is matched by name to NVD's products, helped by a name map that Claude fills in and that
accepts only products NVD really has. Exploited CVEs are ordered by the evidence itself (whether
they're linked to ransomware, seen in current attacks, open to a ready-made attack tool, how much
exploitation has been reported), and the report shows that evidence rather than folding it into a score. It runs
on your own server as an MCP server that a team can use from Claude Code, each person with their own
token and role, with defences against abusive clients. Every CVE, version and host in Claude's
nightly action plan is checked against the report, and every product it proposes against NVD. Its
data sources are free (VulnCheck's Community plan, NVD and EPSS), and a paid VulnCheck plan adds its
exploit intelligence, product identification and analysis of CVEs NVD hasn't analysed.

---

## How it decides what must be fixed

Every check, whatever its source, goes through the same four steps:

```
 1. What's installed? --> 2. Which CVEs affect it? --> 3. Which are exploited? --> 4. What to do
    package lists            Trivy (distro packages)        VulnCheck KEV               group into actions,
    software lists           NVD (by product name)          (and likely: EPSS)          pick fixed versions,
    hand-written lists                                                                  Claude writes the plan
```

**Step 2 uses two methods,** depending on what the software is:

- **Packages from a supported Linux distribution** (Ubuntu, Debian, RHEL, CentOS, Rocky, Alma, Oracle,
  Amazon Linux, SLES, openSUSE, Photon OS, Azure Linux, Alpine) are checked by **Trivy** against that
  distribution's own security notices, and language packages (pip, npm, Maven and so on) against their
  ecosystems' advisories. Distributions often fix a bug without changing the main version number, and
  Trivy knows this, so patched packages aren't flagged. The results match a full Trivy scan of the same
  machine.
- **Everything else** (hand-written lists, your software list, systems Trivy doesn't support such as
  OpenWrt) is matched **by name** against **NVD**, the US government's vulnerability database:
  - must-fix keeps a local, searchable copy of NVD's product dictionary (about 155,000 products) and
    finds every plausible product for a name ("dnsmasq" --> *thekelleys:dnsmasq*). With
    `VULNCHECK_PAID=true`, VulnCheck's product identification is asked first.
  - It then checks the installed version against each CVE's affected versions.
  - A CVE only counts if NVD lists that product (not just the platform it runs on) as vulnerable.
  - Each finding shows which product it came from.
  - Exploited CVEs that NVD hasn't analysed yet are checked too, using Anchore's open analysis of
    them, or with `VULNCHECK_PAID=true` VulnCheck's, which covers about three times as many.
- **Names that search can't place,** because the product is called something else (a *FortiGate*
  runs *FortiOS*, *httpd* is *Apache HTTP Server*), are resolved by **Claude**. Each night it
  recognises them and proposes their NVD products in the action plan; an admin saves each mapping they
  agree with, from Claude Code, to a **name map** that every later check uses and that accepts only
  products NVD has. Nothing is saved unattended, because a wrong mapping would change every later check of that
  name. must-fix also ships a few mappings of its own, for products NVD files in a way search alone
  misses: nginx's CVEs split between two product IDs, and WordPress sharing its name with plugins. Your
  own map overrides them.
- **Packages of a system whose packagers name their NVD product,** as OpenWrt's do in each package's
  build recipe (`PKG_CPE_ID`), are also checked as that product: search can miss it (OpenWrt's `zstd`
  is *facebook:zstandard*, `libpam` is *linux-pam*) or find only a namesake. For OpenWrt, search's
  other guesses then count only if they're named like the package or NVD lists the exact version, so
  namesakes drop out (the 7-Zip-zstd plug-in doesn't pass for zstd). A **plug-in** gathers these
  declarations once a week and says how they combine with search's guesses; must-fix ships OpenWrt's,
  and you can add your own for another system (see "Plug-ins for other systems").
- **Misspelt or misspaced names** you type or list (*Log4jj*, *Open SSH*, *GoogleChrome*) would
  otherwise go unchecked or, worse, be checked as some other product ("Wordpres" as two WordPress
  plugins), whose CVEs look right while the real software's go unseen. must-fix takes such a name as
  the nearest one NVD knows (a typo corrected, two words joined or a word split), checks it, and shows
  it apart in the report as an uncertain identification, with what it was taken as, so a wrong guess
  is easy to spot. A name that already finds products as written keeps them, and what its words name
  when joined is checked as well ("Elastic Search" also as Elasticsearch). Package lists aren't guessed
  at: their names are package names, not typos.

**Step 3** sorts the CVEs found into tiers:

1. **Must patch:** on **[VulnCheck KEV](https://vulncheck.com/kev)**, a list of over 6,000 CVEs with
   evidence of exploitation in the wild, including everything on CISA's list, and with a fix available.
2. **Exploited, no fix yet:** on VulnCheck KEV, without a fix.
3. **Likely to be exploited:** [EPSS](https://www.first.org/epss/), FIRST's daily model, gives them a
   10% or higher probability of being exploited in the next 30 days, whatever their severity. That's an
   estimate, not evidence, and the report says so.
4. **Critical with a fix:** critical severity, not known or likely to be exploited.

The rest are counted, and listed on request.

Every exploited CVE shows how strong the evidence is: whether ransomware gangs use it, whether
VulnCheck's decoy systems see attacks on it, whether a ready-made attack tool exists for it (a
Metasploit module or a Nuclei template, from those projects' own lists), how many exploitation reports
and public exploits there are, and what those exploits do. With a paid VulnCheck plan and
`VULNCHECK_PAID=true`, it adds VulnCheck's exploit intelligence: which ransomware families and
botnets use it, when exploitation was last reported, how many threat actors use it, and how many
exploits exist and how mature they are. Every other CVE shows its EPSS score. EPSS data is used with thanks to FIRST.

**Step 4** groups findings into one action per package or product, with the smallest version that
fixes all of its exploited CVEs. The strongest evidence of exploitation comes first: ransomware still
being reported exploited (in the last 90 days), then attacks VulnCheck sees, then a ready-made attack
tool, then the number of exploitation reports. A ransomware link without a recent report doesn't
move a CVE up the order: measured against later exploitation reports, it predicts fewer attacks than
no link at all. With the paid data, VulnCheck's exploit intelligence refines that order: among CVEs the
evidence above ranks equal, those used by botnets come first, then the most recently exploited, then
those used by the most threat actors.

---

## What the data shows

Figures from December 2026; both lists change daily.

**VulnCheck KEV against CISA's list.** VulnCheck KEV, which must-fix uses even on VulnCheck's free
plan, listed 6,335 exploited CVEs. CISA's KEV listed 1,825, all of them on VulnCheck's too (bar one
CISA added that day). The 4,511 only VulnCheck listed aren't obscure: 44% had a ready-made Metasploit
module or Nuclei template, and 45% had been reported exploited in the previous 90 days, more than the
36% of those on both lists. For the 771 CVEs CISA listed from 2024 on, VulnCheck's first recorded
evidence of exploitation came before CISA's listing for 70% of them, and never after it: for those,
a median of a week earlier, and for a quarter of them more than two months earlier.

**must-fix's order against EPSS and severity.** A backtest rebuilt what was known about every CVE on
VulnCheck KEV on the first of each month from April 2024 to September 2026 (30 dates, about 3,000 to
5,250 CVEs each), ordered them, and checked which were reported exploited again within the next 90
days, as about 3 in 10 were. must-fix's order put a CVE that was above one that wasn't 89% of the
time; ordering by FIRST's EPSS did so 71% of the time, and by CVSS severity 61%. It led EPSS on every
one of the 30 dates, by at least 11 points, also after EPSS's fourth version (March 2025) raised
EPSS's own score from about 67% to 73%. Its first 10% held 32% of the CVEs still being attacked;
EPSS's held 22%, and severity's 13%. Counting only reports from sources other than sensors
(advisories, vendors, researchers; about 1 in 10 CVEs), must-fix's order still led: 74%, against 64%
for EPSS and 59% for severity. With VulnCheck's paid data, the order adds VulnCheck's exploit
intelligence (the ransomware families, botnets and threat actors behind each CVE, and when each was
last reported) to rank the CVEs the evidence above can't separate.

A ransomware link leads the order only when it's recent because, in the same data, a CVE linked to
ransomware within the past year was reported exploited again within 90 days 56% of the time, one
linked only earlier 20%, less than one never linked (27%). That rule was chosen on this data; without
it, the order scored 82%. Across the 30 dates, 63% of the CVEs still being attacked weren't on CISA's
list at the time (31% counting only reports from sources other than sensors).

How to read these: "reported exploited again" means a new exploitation report recorded by VulnCheck,
mostly from sensors watching internet-facing services, which attacks on browsers and Office rarely
reach, and VulnCheck's earlier reports help predict its later ones. VulnCheck dates
evidence by when it happened, so the rebuilt past knew slightly more than anyone did at the time,
which favours must-fix against EPSS by an amount the backtest can't measure; for the same reason,
"first recorded evidence" is when VulnCheck's first report is dated, not when VulnCheck listed the
CVE. The differences between the orders are well outside their 95% confidence ranges.

---

## Components

| Component | What it is | How must-fix uses it |
|---|---|---|
| [Trivy](https://trivy.dev) | Open-source vulnerability scanner (Aqua Security) | Runs as a server holding its vulnerability database. Every package list is turned into an SBOM and scanned against it |
| [VulnCheck KEV](https://vulncheck.com/kev) | VulnCheck's list of known exploited vulnerabilities | Downloaded every 12 hours; decides what's "must patch" |
| VulnCheck NVD API | VulnCheck's copy of NIST's NVD API | Looks up CVEs and affected versions for products matched by name |
| [Anchore's NVD additions](https://github.com/anchore/nvd-data-overrides) | Anchore's open (CC0) product data for CVEs NVD hasn't analysed yet | Matches exploited CVEs NVD hasn't analysed, without a paid VulnCheck plan |
| [EPSS](https://www.first.org/epss/) | FIRST's daily estimate of each CVE's probability of being exploited | Downloaded daily; picks out the CVEs likely to be exploited and gives every other CVE a score |
| [Metasploit](https://github.com/rapid7/metasploit-framework) and [Nuclei](https://github.com/projectdiscovery/nuclei-templates) | Open-source attack tools: Metasploit's modules and Nuclei's templates | Their lists of modules and templates, downloaded daily without a paid VulnCheck plan, show which exploited CVEs anyone can attack with a ready-made tool; with a paid plan, VulnCheck's exploit intelligence names them |
| [NVD product dictionary](https://nvd.nist.gov/products/cpe) | NIST's list of every product NVD tracks | Downloaded weekly into a local full-text index, so names can be searched like `apt search` |
| [Claude Code](https://claude.com/claude-code) | Anthropic's coding agent | Runs headless after each nightly scan to write the action plan, which proposes products for names search can't place. Also the desktop client for on-demand checks through MCP |
| MCP server | Model Context Protocol endpoint | Lets Claude Code on any machine on your network check lists and fetch reports |

It runs as three Docker containers, plus two optional ones:

| Container | Role |
|---|---|
| `trivy-server` | The Trivy vulnerability database, updated daily |
| `scheduler` | Runs the nightly report, then Claude Code |
| `mcp` | MCP server for Claude Code (port 8091) |
| `api` | Optional: receives package lists from other machines (port 8090); runs only with `COMPOSE_PROFILES=api` |
| `docker-proxy` | Optional: lets the scheduler read the running containers and their images, and nothing else of Docker; runs only with `containers` in `COMPOSE_PROFILES` |

See [ARCHITECTURE.md](ARCHITECTURE.md) for how it all works inside.

---

## Requirements

- **A Claude subscription with Claude Code**, to use must-fix from your desktop and, on the server,
  for the nightly action plan, which also proposes name mappings. The server uses a long-lived token
  you create with `claude setup-token`; an Anthropic API key works too. Without either, the report
  has no action plan.
- **A VulnCheck Community API key**, which is free. Sign up at [vulncheck.com](https://vulncheck.com)
  and create a token at https://console.vulncheck.com/settings/tokens.
- **Docker with Compose v2** on a Linux server.
- **One of the distributions listed under "Step 2" above on the server**, to check the server's own
  packages. Except on Debian and Ubuntu, set `HOST_PKG_DB` in `.env`. On any other system (e.g.
  Fedora), the report says the server's packages weren't checked; everything else still works.
- About 2 GB of disk for the vulnerability databases, and about 180 MB of downloads a day.

---

## Quick start

```bash
cp env.example .env && chmod 600 .env
# Edit .env:
#   VULNCHECK_API_TOKEN      your VulnCheck token
#   LAN_TOKEN                a secret for the API and the Trivy server:  openssl rand -base64 32
#   CLAUDE_CODE_OAUTH_TOKEN  from:  claude setup-token
#   TZ, SCHEDULE_TIME        when the nightly report runs, e.g. Europe/Berlin, 03:17
docker compose up -d --build
bin/add-user you@example.com --admin   # prints your MCP token
bin/run-now                            # first report right away
less data/reports/latest.md
```

The first start downloads the vulnerability databases, which takes a few minutes. After that, a
report is written every night at `SCHEDULE_TIME`.

---

## Configuration

All settings are in `.env`; [`env.example`](env.example) describes each one.

| Setting | Purpose |
|---|---|
| `VULNCHECK_API_TOKEN` | VulnCheck Community token (required) |
| `VULNCHECK_PAID` | `true` to use VulnCheck's paid data: its exploit intelligence, its analysis of exploited CVEs NVD hasn't analysed yet, and its product identification for names (needs a paid VulnCheck plan; default `false`) |
| `LAN_TOKEN` | Shared secret for the machines on your network that send their package lists to the API, and for the Trivy server (required). Claude Code uses each user's own token instead (see "Users and roles") |
| `RATE_LIMIT` | Checks each MCP user may run a minute (default 30; 0 for no limit) |
| `CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_API_KEY` | Claude credential for the nightly step |
| `CLAUDE_MODEL` | Model for the nightly step (default `opus`; `sonnet` if your Claude plan lacks Opus) |
| `MAIL_TO`, `MAIL_FROM`, `MAIL_FORMAT`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD` | Optional: email the nightly report (see "The nightly email") |
| `SCHEDULE_TIME`, `TZ` | When the nightly report runs |
| `SOFTWARE_LIST_PATH` | Optional Markdown software list |
| `HOST_NAME` | Name for this machine in reports (default: its hostname) |
| `HOST_PKG_DB` | Folder of this machine's package database (default: Debian and Ubuntu's) |
| `PLUGINS_DIR` | Folder of your own plug-ins for systems checked by name (default `./plugins`; see "Plug-ins for other systems") |
| `API_PORT`, `MCP_PORT` | Ports (8090, 8091), the only ones published |
| `COMPOSE_PROFILES` | `api` to run the API for other machines' package lists, `containers` to run the Docker proxy that `SCAN_CONTAINERS` needs, or both, `api,containers` (default: neither) |
| `SCAN_CONTAINERS`, `CONTAINER_EXCLUDE` | `true` to check the images of the containers running on this machine every night (default `false`), and the containers to leave out, as comma-separated name patterns (see "The images of your running containers") |
| `SCAN_CONTAINER_JAVA`, `JAVA_DB_REFRESH_DAYS` | `true` to check the Java archives in those images too (default `false`), and how many days to keep Trivy's Java database, a download of about 1 GB, before fetching a new one (default 90) |
| `COMPOSE_FILE` | `docker-compose.yml:docker-compose.host-network.yml` for Docker's host networking (see "An internet-facing host") |
| `REPORT_KEEP_DAYS` | Days to keep the dated reports in `data/reports` (default 7; 0 keeps all) |
| `BAN_AFTER_FAILURES`, `BAN_HOURS` | Refused MCP requests from one address within an hour before it's banned (default 10; 0 for no bans), and for how long (default 24 hours) |
| `CONNECTIONS_PER_ADDRESS`, `TLS_HANDSHAKE_SECONDS`, `HEADER_SECONDS`, `BODY_SECONDS` | The limits on slow clients, the same for the MCP server and the API: connections per address (default 20; 0 for no limit), and seconds for the TLS handshake (10), a request's headers (10) and its body (60) (see "An internet-facing host") |
| `MCP_CONCURRENT_SCANS` | Package lists the MCP server scans at once (default 2); more wait up to five minutes for their turn, then are refused as busy |
| `MCP_MEMORY_LIMIT` | Memory the MCP server's container may use, swap included (default `5g`) |
| `API_CONCURRENT_SCANS` | Package lists the API scans at once (default 2); more wait up to five minutes for their turn |
| `API_MEMORY_LIMIT` | Memory the API's container may use, swap included (default `5g`) |
| `INDEX_TIMEOUT_SECONDS` | Seconds `check_packages` waits on a distribution's package index, for each of a mirror's addresses and each wait for data (default 10); too short, and findings can be missed |

must-fix writes no log files of its own: its containers log to standard output (`docker logs`), and
how much of that Docker keeps is set in Docker's configuration; a container's log goes with it when it's
recreated, as an update does. The one record it keeps is that of the MCP server's bans (see "An
internet-facing host").

### HTTPS

The API and the MCP server serve HTTPS on their ports when they find a certificate, and plain HTTP
otherwise. Three settings in `.env` say where it is: `TLS_DIR`, the folder, which is mounted read-only
(default `data/tls`), and `TLS_CERT` and `TLS_KEY`, the certificate chain and its private key inside
it (default `fullchain.pem` and `privkey.pem`). After changing them, run `docker compose up -d`. A
renewed certificate is used from the next connection on, with no restart. Clients then use
`https://` and the name the certificate is for, in `MUSTFIX_URL` and `claude mcp add` below.

Following the NSA's advisory of December 2026, which no longer trusts 256-bit elliptic curves such as
X25519 and P-256 on their own, the servers accept only TLS 1.3, with key exchange on the post-quantum
hybrid X25519MLKEM768 the advisory asks for, or else on P-384, and prefer AES-256. Current Claude Code,
`curl` and browsers support that; clients built on OpenSSL before 3.5 get P-384. Use an RSA key of
3072 bits or more, or P-384, for the certificate.

**With Let's Encrypt and certbot,** which renews the certificate by itself. Its DNS challenge works for
a server that can't be reached from the internet: certbot proves you own the domain through your DNS
provider's API, using that provider's certbot plugin. Ask for an RSA key, e.g. `certbot certonly
--key-type rsa --rsa-key-size 4096 --authenticator dns-<provider> <the plugin's options> -d
must-fix.example.com`, and point must-fix at certbot's folder:

```
TLS_DIR=/etc/letsencrypt
TLS_CERT=live/must-fix.example.com/fullchain.pem
TLS_KEY=live/must-fix.example.com/privkey.pem
```

The name must resolve to the server on your network, for example through your local DNS.

**Without a domain,** make a self-signed certificate for the server's address, then have each client
trust `fullchain.pem`: Claude Code reads your operating system's certificate store, or a file named in
`NODE_EXTRA_CA_CERTS`; `curl` takes `--cacert` or `CURL_CA_BUNDLE`.

```bash
sudo mkdir -p data/tls
sudo openssl req -x509 -newkey rsa:4096 -nodes -days 1825 -subj /CN=must-fix \
  -addext "subjectAltName=IP:192.0.2.10" -keyout data/tls/privkey.pem -out data/tls/fullchain.pem
```

### An internet-facing host

must-fix can serve its MCP server to people outside your network, from a host that faces the
internet. Give it a certificate (see HTTPS above) and users (see "Users and roles"), leave the API
off (no `COMPOSE_PROFILES`; it's for machines on your own network), and open only the MCP port in the
firewall.

**Docker's published ports bypass host firewalls** such as UFW: Docker adds its own rules ahead of
them. Either restrict the port with your provider's firewall or Docker's `DOCKER-USER` chain, or use
host networking, so the host's own firewall applies. For host networking, add this line to `.env` and
run `docker compose up -d`:

```
COMPOSE_FILE=docker-compose.yml:docker-compose.host-network.yml
```

The MCP server then listens on the host's port 8091 itself (`MCP_PORT` doesn't apply), on IPv4 and,
where the host has it, IPv6, and the Trivy server on 127.0.0.1 only. Under standard networking,
connections Docker relays through its own proxy (IPv6 ones, by default) arrive from Docker's gateway,
which is never banned; host networking avoids that too.

**Bans.** An address whose requests are refused `BAN_AFTER_FAILURES` times within an hour (default
10) is banned for `BAN_HOURS` (default 24): its connections are reset as soon as they're accepted,
before any TLS. A connection closed for sending a request too slowly (below) counts as a refused
request. A request with a valid token resets an address's count. An IPv6 address is banned with its
whole /64. The machine itself and Docker's gateway are never banned. Each ban is recorded in
`data/bans/history.jsonl`, with why the address was refused, and a restart of the `mcp` container keeps
the bans still in force. To see them, newest first:

```bash
bin/banned-addresses
```

**Slow clients.** Without a token, nobody can hold the MCP server's connections open for long. The
API, when it runs, has the same limits, so that a stuck machine on your network can't tie it up
either, but no bans:

- An address may hold at most `CONNECTIONS_PER_ADDRESS` (default 20) connections at once; a new one
  beyond that is reset as soon as it's accepted, before any TLS. An IPv6 address counts with its
  whole /64.
- A client has `TLS_HANDSHAKE_SECONDS` (default 10) to complete the TLS handshake, `HEADER_SECONDS`
  (default 10) to send a request's headers (counted again after each answer on a kept-alive
  connection), and `BODY_SECONDS` (default 60) to send its body after the headers. A connection that
  misses the header or body limit is closed and, on the MCP server, counts towards a ban. A request
  that arrived in time isn't limited, however long its answer takes.
- A request answered before its body has all arrived (refused for its token, or larger than the MCP
  SDK's limit of 4 MiB) is closed once answered.
- The machine itself and Docker's gateway aren't limited.

**Memory.** The MCP server's container may use at most `MCP_MEMORY_LIMIT` and the API's
`API_MEMORY_LIMIT` (default 5g each), swap included, so that a flood of requests or a huge package
list can't take memory from the host's other services. Each server scans at most
`MCP_CONCURRENT_SCANS` or `API_CONCURRENT_SCANS` package lists at once (default 2 each); the others
wait their turn, for up to five minutes, then are refused as busy. A scan's memory grows with the size
of its list, so leave room for that many of your largest lists at once, and on a machine with little
memory lower both settings. Beyond its limit, the kernel stops a process in the container: a check
fails, or the server stops and Docker restarts it.

**Logs.** `docker logs must-fix-mcp` has a line for every refused request, every connection closed for
sending a request too slowly, every ban, and each time an address reaches the connection limit, which
a host tool such as fail2ban can watch:

```
2026-12-05 20:31:09 auth failed from 203.0.113.5: wrong token
2026-12-05 20:31:10 closed a slow connection from 203.0.113.5: no complete request headers within 10 seconds
2026-12-05 20:31:11 closed a slow connection from 203.0.113.5: request body not complete within 60 seconds
2026-12-05 20:31:12 banned 203.0.113.5 for 24 hours after 10 failed attempts
2026-12-05 20:31:15 too many connections from 203.0.113.7: 20 open; resetting new ones
```

The reason is one of `no token`, `wrong token`, `unknown upload link` or `health check from outside`.
`docker logs must-fix-api` has the lines for slow connections and the connection limit too, and one line
for each connection that fails, such as a client without TLS 1.3 (`connection error from`).

---

## Using it

### The nightly report

Every night must-fix checks this machine and everything below, then Claude writes the action plan.
Read it in `data/reports/latest.md` (Markdown) or `latest.json`. Dated copies are kept for
`REPORT_KEEP_DAYS` days (7 by default).

### The nightly email

With `MAIL_TO` set, the report is also emailed every night: the subject gives the updates to install
and the exploited CVEs new since the night before, the body the action plan and the summary table,
and the full report is attached. If a night's run wrote no report, the email says so, so a missing
email means the scheduler itself isn't running. For example, through a mail server's submission port
with an account of its own:

```
MAIL_TO=you@example.com
SMTP_HOST=mail.example.com
SMTP_PORT=465
SMTP_USER=must-fix@example.com
SMTP_PASSWORD=<that account's password>
```

The email goes over TLS only (on port 465 from the start, otherwise with STARTTLS) and the server's
certificate is verified, because the report lists your machines' weaknesses; a server that offers
neither gets no email, and the scheduler's log says why. `MAIL_FORMAT=html` adds an HTML version of
the body, with the summary as a table. To try it, run `bin/run-now`.

### The images of your running containers

The software inside your containers comes with their images, which the machine's own updates never
touch. To check it every night, add `containers` to `COMPOSE_PROFILES` (for example
`COMPOSE_PROFILES=api,containers`) and set `SCAN_CONTAINERS=true` in `.env`, then run `docker compose up
-d`. The report then has one section for each image, however many containers use it, named `image
<reference>` (`image debian:12`). It names those containers and says how to update: pull a newer image
and recreate the containers, or for an image pinned by digest, pin a newer one, or for an image built on
the machine, rebuild it. Every running container is checked, must-fix's own included, except those
whose names match `CONTAINER_EXCLUDE` (e.g. `test-*,old-db`).

The scan goes through `docker-proxy`, which holds the Docker socket, read-only; no must-fix container
has the socket itself, since access to it is root on the machine. The proxy has no network and listens
only on a file shared with the scheduler. It answers only read requests, and only for the list of
running containers and the images. So the scheduler can read every image in full, including anything
baked into one, secrets too, but not a container's settings, files or logs, and it can change nothing.
The proxy's rules are in `docker-proxy/haproxy.cfg.template`.

While an image is scanned, it's exported to a temporary file in `data/cache`, as large as the image, so
leave room for your largest one. Java software in the images (`.jar`, `.war`, `.ear` and `.par` archives) is
checked only with `SCAN_CONTAINER_JAVA=true`, because Trivy then needs its Java database, about 1 GB,
fetched again every `JAVA_DB_REFRESH_DAYS` days (90); without it, each image's section says its Java
software wasn't checked.

### Your software list

For software not installed by the package manager, keep a Markdown table and point `SOFTWARE_LIST_PATH` at it:

| Software | Version |
|---|---|
| Atlassian Confluence | 7.13.0 |
| Grafana | 8.3.0 |
| FortiGate | 7.2.4 |

Write names the way the vendor does. For names search can't place, like FortiGate above, Claude's
nightly action plan proposes the NVD product, and you save it from Claude Code with must-fix's
`remember_product`. An optional Match column lets you name a package ecosystem (`pypi`, `npm`,
`maven`…), a package URL or an exact NVD product ID. See [`software.example.md`](software.example.md).

### Other machines on your network

The API that receives the lists is optional: add `COMPOSE_PROFILES=api` to `.env` and run `docker
compose up -d`. Then copy [`mustfix/send-inventory.sh`](mustfix/send-inventory.sh) to a Debian, Ubuntu
or Raspberry Pi machine and run:

```bash
MUSTFIX_URL=http://<must-fix-server>:8090 MUSTFIX_TOKEN=<LAN_TOKEN> ./send-inventory.sh
```

It prints that machine's report, and the server re-checks the machine every night from then on.
Run it from the machine's own cron to keep the list current. Other systems can send an SBOM instead:
`trivy rootfs / --format cyclonedx -o sbom.json`, then `./send-inventory.sh --sbom sbom.json`.

### From Claude Code on your desktop

Each person needs their own token from an admin (see "Users and roles" below). Connect Claude Code to
must-fix once, from inside Claude Code:

```
! claude mcp add --transport http must-fix http://<must-fix-server>:8091/mcp --header "Authorization: Bearer <your token>" --scope user
```

Restart Claude Code, then just ask:

- *"What must I patch? nginx 1.18.0, Jenkins 2.441, FortiOS 7.2.4, Confluence 7.13.0"*
- *"What must I patch in C:\Users\me\web-vm-packages.txt? It's an Ubuntu 22.04 VM."* The file is
  uploaded directly, so even thousands of packages take seconds.
- *"Do I need to patch dnsmasq 2.91?"*
- *"How serious is CVE-2026-123158 for me?"*, or after a check, *"What happens if I don't patch these?"*
- `/mcp__must-fix__host-report` for the server's own nightly report.
- *"What can must-fix do?"* for a guide with examples and how it works, and *"How does must-fix work in
  detail?"* for the full description.

| Tool | Purpose |
|---|---|
| `check_packages` | Package-manager output, pasted as-is: `apt list --installed`, `dpkg -l`, `dpkg-query`, `rpm -qa`, `apk info -v`, `apk list -I` (including OpenWrt), `pip freeze`, `npm ls` |
| `get_upload_url` | Uploads a saved package list without passing it through the conversation; for a system Trivy doesn't cover, it also names the command that lists that system's packages, when must-fix knows one |
| `check_software` | Hand-written lists, matched by name. Ask for "all CVEs" to list every CVE found, not just the urgent ones |
| `cve_details` | How serious CVEs are: exploitation in the wild, how weaponised, what an attacker gains, which of your machines have them (admins only), links to the fix |
| `find_product` | Searches NVD's products by name, like `apt search` |
| `remember_product` | Saves a name --> product mapping to the shared name map (admins only) |
| `forget_product` | Deletes a wrong mapping from the name map (admins only); must-fix's own mappings can only be overridden, with `remember_product` |
| `get_host_report` | The latest nightly report (admins only) |
| `help` | What must-fix can do, with examples, and how it works; in detail on request |

For package lists, say which OS they came from (e.g. "Debian 12"). For a system Trivy doesn't cover,
such as an OpenWrt router, just say what it runs ("check my router, it's OpenWrt 25.12"): must-fix tells
Claude Code the command that lists that system's packages (`apk list -I` for OpenWrt), which it runs on the
machine before sending the output. For exact results on Ubuntu or Debian, use
`dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${Source}\t${Status}\n'`;
`apt list --installed` also works.

### Plug-ins for other systems

A system whose packages Trivy doesn't cover, such as OpenWrt, can have a plug-in; must-fix ships
OpenWrt's. A plug-in is an entry in `plugins.json` in your plug-in folder (`PLUGINS_DIR`, default
`./plugins`), whose entries add to or replace must-fix's own. An entry can give:

- a program, run weekly, that reports the NVD product the system's packagers declare for each package;
- how those declarations combine with search's guesses (`merge`: `add`, `prefer` or `replace`);
- the command that lists the system's installed packages, which must-fix tells desktop sessions;
- patterns for reading that command's output.

So a new system needs no change to must-fix (see [ARCHITECTURE.md](ARCHITECTURE.md), "Extending"). To
choose a `merge`, see what each would do to a sample list from that system:

```bash
docker exec -i must-fix-scheduler python3 /app/plugin_compare.py <system> - < sample-list.txt
```

The folder is mounted read-only, into the scheduler only. A plug-in runs with the scheduler's access,
its tokens included, so install one only if you trust it as you trust must-fix itself.

### Users and roles

Everyone who uses the MCP server has their own token, so you can see who did what (each tool call is
logged with the user's email and the address it came from) and revoke one person's access. A request
without a valid token gets a bare `401` and nothing else, whatever it asks for. Each user has one of
two roles:

- **user:** checks (`check_packages`, `get_upload_url`, `check_software`), `cve_details` without the
  section on your machines, `find_product` and `help`.
- **admin:** everything, including the server's nightly report (`get_host_report`), which of your
  machines have a CVE, and changes to the name map (`remember_product`, `forget_product`), which
  affect every later check and the nightly report.

Manage users on the server; a change applies from the next request, with no restart:

```bash
bin/add-user alice@example.com               # role user; prints the token
bin/add-user bob@example.com --admin
bin/list-users                               # email, role, created, last used
bin/reissue-token alice@example.com          # a new token; the old one stops working
bin/revoke-user alice@example.com
```

A token is printed only when it's made: give it to its user, who adds it to Claude Code as above. The
server keeps only its hash, in `data/users/users.json`. Tokens don't expire. Each user may run
`RATE_LIMIT` checks a minute (30 by default). At most `MCP_CONCURRENT_SCANS` package lists, pasted
with `check_packages` or uploaded, are scanned at once for all users together (2 by default); a list
that waits more than five minutes for its turn is refused as busy, logged as `<email> from <address>
check_packages: refused, server busy` or `<email> from <address> upload: refused, server busy`.

---

## Useful commands

Run these on the server, in the must-fix folder. The scripts in `bin/` are short wrappers around
`docker compose`, and work from any folder.

```bash
# Users of the MCP server; a change applies from the next request
bin/add-user alice@example.com               # role user; prints the token
bin/add-user bob@example.com --admin
bin/list-users                               # email, role, created, last used
bin/reissue-token alice@example.com          # a new token; the old one stops working
bin/revoke-user alice@example.com            # deletes the user

# The nightly run, now
bin/run-now                                  # report, action plan and email
bin/run-report-only                          # report only: no action plan, no email
less data/reports/latest.md

# The name map
bin/name-map list                            # must-fix's own entries too
bin/name-map search "FortiGate" 7.2.4        # NVD products for a name
bin/name-map set "FortiGate" cpe:2.3:o:fortinet:fortios
bin/name-map remove "FortiGate"

# Addresses the MCP server banned, newest first: why, and whether each ban is still in force
bin/banned-addresses

# Who called the MCP server from where: each user's addresses, most calls first
bin/caller-addresses

# Plug-ins: run them all now rather than weekly
bin/refresh-plugins

# After editing the software list, if your editor saves by replacing the file
docker compose restart scheduler

# Status and logs
docker compose ps
docker logs must-fix-scheduler    # nightly runs, the action plan and the email
docker logs must-fix-mcp          # tool calls, refused requests and bans
docker logs must-fix-api          # package lists received

# Update must-fix
git pull && docker compose up -d --build
```

An update leaves the previous `must-fix:local` image behind, untagged; [ARCHITECTURE.md](ARCHITECTURE.md),
"Operating it", shows how to remove it safely.

---

## What a report contains

- **Action plan:** written by Claude, most urgent first, with the commands to run, and the products it
  proposes for names search couldn't place. Its first line says whether every CVE, version and host it
  names is in the report and every product it proposes is in NVD, or which aren't.
- **Summary:** for each machine, its must-fix updates, exploited CVEs, and what's new since the last
  run.
- **A section for each machine,** and for each image of your running containers when
  `SCAN_CONTAINERS` is on (with how to update it), in this order:
  - **Counts,** including everything found but not listed, by severity, so a CVE missing from the
    lists isn't mistaken for one that wasn't found. Below them, any package advisory that GitHub gives no
    CVE number (a GHSA number) but whose text names an exploited CVE, for you to check whether it's the
    same flaw: must-fix doesn't call it exploited, because the text can't tell.
  - **Must fix:** exploited CVEs with an update available, the version that fixes them, and where the
    software is.
  - **Exploited, no fix yet:** with mitigations in the plan.
  - **Uncertain identifications:** only when a name wasn't known as written and was taken as the
    nearest name NVD knows; each with what it was taken as and its CVEs, which aren't in the other
    lists or the counts. If a guess is wrong, check again with the right name.
  - **Likely to be exploited:** not known to be exploited yet, but with an EPSS score of 10% or more.
  - **Critical, update available (not known to be exploited):** to patch soon after the exploited
    ones; often the same upgrade covers them (`REPORT_CRITICAL=false` turns this off).
  - **Other CVEs found:** only when a check asks for all CVEs, the 250 most severe.
  - **All CVEs in the tables above:** each with its severity, how it's exploited (or its EPSS score),
    its fixed version and a short description.
  - **Coverage:** for lists matched by name, each entry's result and the NVD product(s) it was
    checked against, or why it couldn't be checked.

---

## Data, privacy and network use

- **What stays local:** package lists from other machines are stored in `data/inventories/` so they
  can be re-checked nightly. Lists checked from Claude Code are not stored.
- **What goes out:**
  - Matching by name sends product names and versions to VulnCheck's API. Distribution package lists
    are matched locally by the Trivy server.
  - `cve_details` sends the IDs of the CVEs asked about to VulnCheck. With `VULNCHECK_PAID=true`, the
    IDs of the exploited CVEs a check finds are sent too, to look up their exploit intelligence.
  - The nightly run fetches exploited CVEs' records from VulnCheck and GitHub by CVE ID: nothing about
    your software.
  - The downloads below send nothing but the requests. EPSS scores are looked up in a downloaded file,
    so no CVE list is sent to FIRST.
  - With `MAIL_TO` set, the nightly report goes by email to that address, through `SMTP_HOST`.
- **Downloads:** about 180 MB a day in total:
  - Trivy database: ~146 MB, daily
  - NVD product dictionary: 85 MB, weekly
  - VulnCheck KEV: ~2 MB, twice a day
  - EPSS scores: ~3 MB, daily
  - Without `VULNCHECK_PAID`: Metasploit's module metadata and Nuclei's list of CVE templates from
    GitHub, ~14 MB, daily, when a report or `cve_details` needs them
  - OpenWrt's package recipes from GitHub: about 30 MB, weekly
  - A distribution's package index (Ubuntu, Debian or Alpine), 1 to 17 MB, at most daily, only for a
    pasted list that lacks source package names, such as `apt list`
  - With `SCAN_CONTAINER_JAVA=true`: Trivy's Java database, about 1 GB, every `JAVA_DB_REFRESH_DAYS` days
    (90)
  - The record of every exploited CVE, once (a request to VulnCheck for each, and to Anchore's data
    on GitHub for each that NVD hasn't analysed: several minutes the first night), then only new ones
  - With `VULNCHECK_PAID=true`: VulnCheck's ransomware and botnet lists, ~3 MB, daily, plus one
    small request per exploited CVE in a report; and its threat-actor list, ~4 MB, daily once
    `cve_details` is used
- **VulnCheck rate limit:** the Community plan allows 1,000 requests a minute; must-fix keeps itself
  to about 600.

## Security notes

- **Secrets:** tokens live only in `.env`, except the MCP users' tokens, which aren't stored at all:
  `data/users/users.json` holds only their hashes. Keep `.env` private (`chmod 600`) and out of
  version control; `.gitignore` covers it and `data/`.
- **Network:** the MCP server and, when its profile is on, the API are the only services reachable
  from the network. The API needs the shared `LAN_TOKEN`, the MCP server each user's own token, and
  addresses that keep failing are banned (see "An internet-facing host"). Give them a certificate (see HTTPS above);
  without one they use plain HTTP, so use them only on a trusted network or behind an HTTPS reverse
  proxy.
- **Containers:** they have a read-only filesystem and no Linux capabilities. The host's package
  database is mounted read-only. The Docker socket is mounted, read-only, only into the optional
  `docker-proxy`, which lets the scheduler read the running containers' list and images and nothing
  else (see "The images of your running containers").
- **The headless Claude step** may only run must-fix's report script and its search of NVD's products,
  and edit the report files; it can't change the name map.
- **Pinned images:** every image must-fix uses is pinned by digest, Trivy's in particular: Trivy
  0.69.4–0.69.6 and its `latest` tag briefly shipped malware in March 2026
  ([GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).

## Limitations

- **"Exploited" means listed in VulnCheck KEV.** A brand-new exploited bug appears once VulnCheck
  adds it.
- **Name matching is less precise than distro matching.** It depends on NVD's product data, can't
  see fixes a vendor or distribution backported, and takes products' fixed versions from the CVE
  records' version ranges or the vendor's data, which don't always give one ("see vendor advisory").
- **Package names are harder than product names.** A package name, as in OpenWrt lists, can match an
  unrelated product of the same name, or a related one (`libmariadb`, a client library, as the MariaDB
  server). The report shows which product each CVE came from, and an admin can save the right one
  with `remember_product`, which fixes it for every later check.
- **Typed-in versions of distribution packages** (e.g. OpenSSH 8.9p1 from Ubuntu 22.04) are compared
  with upstream versions, so the distribution's backported fixes aren't seen. Send the machine's
  package list instead.
- **"Likely to be exploited" is an estimate** (EPSS), not evidence of exploitation.
- **Distribution-specific packages** with no upstream project, such as OpenWrt's `uci` or `luci`,
  can't be checked.
- **Windows and Office patch levels** aren't covered.
- **Paid VulnCheck data** is optional: with a paid plan, `VULNCHECK_PAID=true` adds VulnCheck's
  exploit intelligence, its analysis of exploited CVEs NVD hasn't analysed, and its product
  identification for names. Vendor advisories with fixed versions aren't used.

## Licence

MIT; see [LICENSE](LICENSE).

## Acknowledgements

must-fix is built on [VulnCheck](https://vulncheck.com)'s data. Its free Community plan supplies
the core of every report: VulnCheck KEV, the list of exploited vulnerabilities that is a superset
of CISA's, with most of the evidence must-fix orders them by, and the NVD records must-fix matches
software against. VulnCheck also generously gave the author access to its paid data while must-fix
was being built, which is how the optional paid features were developed and tested: exploit
intelligence, VulnCheck's analysis of exploited CVEs NVD hasn't analysed yet, and product
identification.

must-fix also relies on NIST's NVD, FIRST's EPSS, Aqua Security's Trivy, Anchore's NVD additions,
and the Metasploit and Nuclei projects.

must-fix is an independent project, not affiliated with or endorsed by VulnCheck.
