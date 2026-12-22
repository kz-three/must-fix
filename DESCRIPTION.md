# must-fix: what it does and how it works

must-fix answers one question about your software: *which of it has vulnerabilities that attackers
are exploiting, or are likely to exploit soon, and what exactly should be updated?* A typical scanner
reports thousands of CVEs per machine; an ordinary Ubuntu server easily has several thousand. must-fix
reduces those to the handful that matter and turns them into concrete actions, such as "upgrade
log4j-core to 2.17.1".

It's used in two ways:

- **Every night, on its own.** It checks the server it runs on, a software list kept there for
  anything a package manager didn't install, the package lists other machines on the network send
  to its API and, if it's turned on, the images of the Docker containers running on the server.
  Claude writes a prioritised action plan at the top of the report, which can be emailed.
- **On demand, through its MCP server.** From a Claude Code session, each person with their own token
  can check any machine's package list, pasted or uploaded, or software typed in their own words,
  misspellings included, and get a report back. They can also ask how serious a CVE is and what not
  patching it risks; admins can see which of the machines in the nightly report have it, and read that
  report.

## Where the inventories come from

must-fix checks five kinds of input:

- **The server's own OS packages,** read nightly from its package database.
- **The images of the Docker containers running on the server,** if it's turned on: each image's
  operating system and language packages, scanned nightly by Trivy through a proxy for Docker's API
  that can only read the list of containers and the images.
- **A software list** in a Markdown file, for anything not installed by a package manager
  (appliances, self-hosted apps).
- **Package lists that other machines on the network send** to its API.
- **Ad-hoc lists from a Claude Code session on a desktop,** through its MCP server: pasted
  package-manager output, an uploaded file, or a typed list like "nginx 1.18.0, FortiGate 7.2.4".

## The data sources

| Source | What it offers |
|---|---|
| **Trivy and its vulnerability database** (Aqua Security) | Each Linux distribution's own security data (Ubuntu, Debian, Red Hat family, Amazon Linux, SUSE, Alpine and others) and the advisories for language packages (PyPI, npm, Maven and so on). For each package, the affecting CVEs, the distribution's fixed version, its status and severity, and a title. It knows when a distribution has backported a fix without changing the version number. |
| **VulnCheck KEV** | Over 6,000 CVEs with evidence of exploitation in the wild, a superset of CISA's list. For each: a curated name, whether ransomware gangs use it, when it was added, whether CISA lists it, how many exploitation reports and public exploits exist and what the exploits do, and whether VulnCheck's decoy systems (canaries) have seen it exploited. It says nothing about versions or fixes. |
| **VulnCheck's paid exploit intelligence** (optional) | With a paid VulnCheck plan: for each exploited CVE, the ransomware families and botnets that use it, when exploitation was last reported, how many threat actors use it, and how many exploits exist and how mature they are. It adds to the free evidence in reports and refines the order: among exploited CVEs the free evidence ranks equal, those used by botnets come first, then the most recently exploited. Asked about a CVE, must-fix also names the threat actors and the most dangerous exploits. |
| **Metasploit's and Nuclei's lists** (open data, on GitHub) | Which CVEs have a ready-made attack tool, a Metasploit module or a Nuclei template, from the two projects' own lists of their modules and templates, read daily; with a paid VulnCheck plan, its exploit intelligence names them instead. Such a tool lets anyone attack the CVE without writing an exploit. |
| **Anchore's NVD additions** (open data) | Anchore's own product data, in NVD's format, for CVEs NVD hasn't analysed yet. must-fix uses it for the exploited ones: on its own without a paid VulnCheck plan, and where VulnCheck has no analysis with one. |
| **VulnCheck's free mirror of the NVD API** | The US National Vulnerability Database's CVE records: which products and version ranges each CVE affects, its CVSS severity and a description. VulnCheck also passes through the vendor's own "affected" data, which sometimes names the fixed release. |
| **NIST's NVD product dictionary** | About 2.5 million entries describing roughly 155,000 products: their vendor and product IDs, readable titles, every known version, and renames. must-fix condenses it weekly into a local searchable index. |
| **FIRST's EPSS** | A daily probability, for each of about 416,000 CVEs, that it will be exploited in the next 30 days, plus its percentile. It's a model's estimate, not evidence. |
| **OpenWrt's package recipes** (its repositories on GitHub) | For each package, the NVD product OpenWrt's packagers declare for it (`PKG_CPE_ID`), on the latest release branch, read weekly by must-fix's OpenWrt plug-in. Other systems can have plug-ins too. |
| **Distribution package indexes** (Ubuntu, Debian and Alpine mirrors) | Which source package each binary package comes from. Some list formats, like `apt list`, omit this, and security notices are keyed on the source package. |

## How they are combined

Every input goes down one of two paths.

**Packages from a supported distribution, and language packages,** are matched exactly. The list is
converted into the same kind of SBOM (software bill of materials) that Trivy produces when scanning a
machine. Missing source-package names are filled in from the distribution's index first. Trivy then
applies the distribution's own security data. The result matches a full Trivy scan, backported fixes
included. The server's own packages and the images of its running containers need no conversion:
Trivy reads them directly.

**Everything else** is matched by name against NVD. This covers hand-written lists, appliances and
unsupported systems such as OpenWrt.

1. must-fix finds every plausible NVD product for the name. With a paid VulnCheck plan, it asks
   VulnCheck's product identification first. A package of a system whose packagers declare its NVD
   product (OpenWrt) is checked as that product as well. A hand-written name NVD doesn't know as written may be
   misspelt or misspaced: it's then taken as the nearest name NVD knows and checked, and reported
   apart as an uncertain identification (see below).
2. It fetches each product's CVE records. It also checks the exploited CVEs NVD hasn't analysed
   yet: with a paid VulnCheck plan through VulnCheck's own analysis of them, and otherwise through
   Anchore's open one, which covers about a third as many.
3. It evaluates the version ranges locally.
4. It keeps a CVE only if the record marks that product as vulnerable, not merely the platform it
   runs on.
5. It takes the fixed version from NVD's range bounds (or VulnCheck's or Anchore's, for CVEs NVD
   hasn't analysed) or, where those give none, from the vendor's data.

Both paths produce the same kind of finding: one CVE affecting one package or product. Findings are
then sorted into tiers:

1. **Must fix:** on KEV, with an update available.
2. **Exploited, no fix yet:** on KEV, without one.
3. **Likely to be exploited:** an EPSS score of 10% or more.
4. **Critical with a fix:** not exploited or likely, but critical severity.
5. **Everything else:** counted; on request, the 250 most severe are listed.

A package advisory that GitHub gives no CVE number (Trivy then reports it by its GHSA number) never goes in the
exploited tiers, even when its text names an exploited CVE: the text names it whether the package has that flaw
or only a similar one. The report names such an advisory next to its counts instead, with the CVE it names, for
you to check.

Within each tier, findings that one update fixes are grouped into a single action. must-fix computes
the smallest version that fixes all of that group's CVEs, and adds notes for known false positives,
such as Ubuntu's Firefox-to-Snap package. Every CVE gets:

- a short description (KEV's curated name, Trivy's title, or the first sentence of NVD's text);
- its own fixed version and where that version came from;
- an exploitation summary: how strong the evidence of exploitation is (ransomware, decoy-system
  sightings, a ready-made attack tool, exploitation reports, public exploits), or its EPSS score.
  Exploited CVEs are ordered by that evidence, strongest first.

The results come out three ways:

- **The nightly report:** Markdown and JSON, with changes since the previous run, and optionally an
  email with the action plan and summary.
- **The LAN API's responses.**
- **The MCP tools' answers,** which a desktop Claude session summarises for its user.

Asked how serious a CVE is, must-fix gathers the evidence for the user to judge: whether and how it's
exploited in the wild (since when, how often, by which ransomware families, botnets and threat
actors, and whether decoy systems see attacks), how weaponised its exploits are (without a paid plan,
which Metasploit modules and Nuclei templates attack it), what CISA says an attacker gains and
whether attacks can be automated, the conditions in its description, EPSS,
for admins which of the machines in the nightly report have it, and links to the fix. None of it is added to
reports.

## Claude's role on the server

All matching and vulnerability decisions are made by deterministic code. Claude never decides
whether a CVE applies. Every night, after the scan, the scheduler runs Claude Code headless with the
must-fix skill. It has two jobs:

1. **Propose products for names that search couldn't place.** When a software-list entry matched
   nothing, or matched an obviously wrong product, Claude identifies the right NVD product from its own
   knowledge plus a search of the local index. A FortiGate runs FortiOS; `httpd` is Apache HTTP
   Server. Claude proposes the mapping in the plan, with the product IDs and the request that saves it
   from Claude Code (`remember_product`), and an admin saves it to the shared name map, which refuses
   any product ID that doesn't exist in NVD. Nothing is saved overnight: a mapping changes every later
   check of that name, and a wrong or incomplete one saved unattended could report software with
   exploited CVEs as checked without any. Until it's saved, the entry stays as it is, and each night's
   plan proposes it again. Claude leaves entries taken as a guessed name to the user.
2. **Write the action plan** at the top of the report:
   - patch now, then patch soon, then watch;
   - one step per upgrade, with the commands to run;
   - false positives flagged, and mitigations where no fix exists.

Claude runs with tight limits:

- It may run only must-fix's report script and its search of NVD's products, and read and edit the
  report files; it can't change the name map. Everything else is denied without a prompt.
- Host and package names, and the CVE text from NVD, the KEV list and Trivy, are treated as untrusted
  input.
- The scheduler checks that the plan was actually written, and retries once if it wasn't. Then it
  checks every CVE, version and host the plan names against the report, and every product it proposes
  against NVD's product index, and writes the plan's first line: "checked against the report", or what
  the report doesn't have and which proposed products NVD doesn't have. The plan is kept either way.

Off the server, desktop Claude sessions are the MCP clients, each with its user's own token. An
admin's sessions can also save and delete name mappings through `remember_product` and
`forget_product`.

## The difficult parts

Mapping free-form names to product IDs is the hardest problem, with one qualification: it only
affects the by-name path. Distribution packages never need it, because Trivy matches exact package
names against the distribution's own data.

**Why name mapping is hard:**

- **No authoritative mapping exists.** People write brand names; NVD files products under other
  names. A FortiGate is `fortinet:fortios`, and nginx moved from `nginx:nginx` to `f5:nginx`.
- **Namesakes compete.** "Apache Solr" also matches a TYPO3 extension called `apache_solr`, and
  "Confluence" matches a Mattermost plugin.
- **One name can mean several products,** such as Confluence Server and Confluence Data Center.

**How must-fix handles it:**

- **Search:** a local full-text index with several name variants, where established products rank
  higher.
- **Check every plausible candidate** rather than guessing one. Only the top match and products
  that are clearly the same thing are checked by version range: named by vendor and product, or
  named exactly with the vendor in the name or versions on the same release line. The others count
  only on an exact version that NVD's dictionary lists, so unrelated namesakes can't match through
  broad ranges.
- **Short names match whole words only,** so "jq" doesn't find jQuery and "make" doesn't find a
  WordPress "Quiz Maker" plugin.
- **The learned name map** that Claude fills in, and a short one shipped with must-fix for products NVD
  files in ways search can't follow: nginx's CVEs are split between two product IDs that NVD doesn't link,
  so a check of "nginx" used to miss exploited ones, and WordPress shares its name with plugins whose CVEs
  were reported as WordPress's. An installation's own map overrides the shipped one.
- **What packagers declare.** Some systems' packagers name each package's NVD product themselves, as
  OpenWrt's do in its build recipes, and search misses some of those products (OpenWrt's `zstd` is
  filed as Facebook's Zstandard, `libpam` as Linux-PAM). A plug-in gathers the declarations weekly, and
  a check of that system's package list checks the declared product too.
  - The plug-in says how much search's own guesses still count. By default they all do, because a
    packager sometimes names only one of several products NVD files the software's CVEs under (curl).
    OpenWrt's plug-in keeps the guesses named like the package and lets the others count only on an
    exact version. That removes namesakes such as the 7-Zip-zstd plug-in, whose exploited
    vulnerability would otherwise put OpenWrt's zstd on the "patch now" list.
  - A plug-in can also give the command that lists the system's packages, which must-fix passes to
    desktop sessions, and patterns for reading that command's output, which must-fix applies itself.

  So adding a system takes a plug-in, not a change to must-fix, and no plug-in program ever reads a
  list someone sends.
- **Recognising misspelt and misspaced names.** Lists typed by hand have slips in them, and an exact
  match turns a slip into a silent gap: "Log4jj", "Confluance", "Open SSH" or "GoogleChrome" would come
  back unchecked. Some slips are worse, because they land on another product: "Wordpres" would be
  checked as two WordPress plugins, and "Elastic Search" as Elastic App Search. Their CVEs look
  authoritative while the real software, perhaps with an exploited vulnerability, goes unchecked.
  - must-fix works out which product NVD knows was most likely meant (a letter or two out, two words
    that belong together, or one word that should be two) and checks that. It gets the large majority
    of one-letter typos and nearly every misplaced space right.
  - When a name already finds products as written, as "Elastic Search" does, the product its joined
    words name is checked as well, not instead, and the coverage table says so: nothing a correctly
    spelt name finds is ever dropped.
  - A guess can still be wrong, so it's never presented as certain. The report lists each such entry
    in its own section, with what it was taken as, outside the tiers and counts, so a wrong guess
    stands out and a right one takes a moment to confirm. Claude's nightly plan words their actions as
    conditions ("If Log4jj is Apache Log4j: ..."), and desktop sessions ask the user to confirm them.
  - Package lists aren't guessed at, because their names are package names (libubox, uhttpd), not
    typos.

**Reading NVD's version data correctly is nearly as hard,** and it causes silent errors rather than
visible "not matched" entries:

- **Ranges use several conventions,** and an "up to and including" range doesn't name a fix.
- **Editions share a product ID but not a version scheme.** Metabase Enterprise 1.x must not match
  open-source 0.58, while SharePoint's Subscription Edition range must match ordinary 16.0 builds.

**Some limits can't be fixed with this data:**

- Name matching can't see fixes a vendor or distribution backported.
- Fortinet and others publish no machine-readable fixed versions, so "see vendor advisory" remains.
- KEV only learns of exploitation after it happens, which is why must-fix adds EPSS as an estimate.
- Practical limits shape the design: VulnCheck's rate limit, products such as the Linux kernel with
  thousands of CVEs, and the 200,000-character limit on MCP tool results.
