"""On-demand checks of pasted software lists (used by the MCP server).

- check_packages: package-manager output (apt, dpkg, rpm, apk, pip, npm), matched precisely by Trivy
- check_software: hand-written name/version lists, matched by product in NVD (or as packages)
- find_product:   look up / verify NVD product IDs (CPEs) for a name

Terms used in this module:
- product ID: cpe:2.3:<part>:<vendor>:<product>, the first five fields of NVD's CPE names
- name map: the learned table of software names to product IDs in data/maps/name-map.json (name_map.py),
  filled in by Claude or by hand for names that search can't place
- candidate: a product that VulnCheck's identification (with VULNCHECK_PAID on, see _identify) or
  free-text search of the local NVD product index returns for a name. A primary candidate is matched
  by version range when NVD doesn't list the exact version; a secondary one only counts when it does
  (see products.candidates)
- guessed name: what a hand-written name NVD doesn't know as written is taken to mean, with a typo
  corrected, two words joined or a word split in two (see _guess); its products are checked in its
  place, and reports show the entry apart, as an uncertain identification
- declared product: an NVD product that a distribution's packagers declare for one of its packages
  (declared.py; OpenWrt's PKG_CPE_ID); in a check of that distribution's package list it's a primary
  candidate, and the distribution's merge may make the other candidates count less (see _declared)
"""

from __future__ import annotations

import io
import json
import lzma
import os
import re
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import core
import declared
import inventory
import name_map
import products
import reporting
import software_list
import vulncheck

# --------------------------------------------------------------------------- operating systems

# OS names as people write them, mapped to the OS IDs Trivy uses: (alias, os id). parse_os takes the
# first alias that the text starts with; longer aliases come before shorter ones that start the same
# way ("red hat enterprise linux" before "red hat"). OS_FAMILY gives each OS's package format, which
# decides how its SBOM is built. _CODENAMES maps Ubuntu and Debian release codenames, as they appear
# in apt list's suites, to (os id, version).

_OS_ALIASES = [
    ("red hat enterprise linux", "redhat"), ("red hat", "redhat"), ("redhat", "redhat"), ("rhel", "redhat"),
    ("rocky linux", "rocky"), ("rockylinux", "rocky"), ("rocky", "rocky"),
    ("almalinux", "alma"), ("alma linux", "alma"), ("alma", "alma"),
    ("oracle linux", "oracle"), ("oracle", "oracle"), ("ol", "oracle"),
    ("amazon linux", "amazon"), ("amazon", "amazon"), ("amzn", "amazon"),
    ("centos", "centos"), ("ubuntu", "ubuntu"), ("debian", "debian"), ("raspbian", "debian"),
    ("alpine", "alpine"),
    ("suse linux enterprise server", "sles"), ("sles", "sles"),
    ("opensuse-leap", "opensuse-leap"), ("opensuse leap", "opensuse-leap"),
    ("opensuse-tumbleweed", "opensuse-tumbleweed"), ("opensuse tumbleweed", "opensuse-tumbleweed"),
    ("photon os", "photon"), ("photon", "photon"), ("azure linux", "azurelinux"), ("azurelinux", "azurelinux"),
]
OS_FAMILY = {"ubuntu": "deb", "debian": "deb", "redhat": "rpm", "centos": "rpm", "rocky": "rpm",
             "alma": "rpm", "oracle": "rpm", "amazon": "rpm", "alpine": "apk", "sles": "rpm",
             "opensuse-leap": "rpm", "opensuse-tumbleweed": "rpm", "photon": "rpm", "azurelinux": "rpm"}
SUPPORTED_OS = ("Ubuntu, Debian, RHEL, CentOS, Rocky, AlmaLinux, Oracle Linux, Amazon Linux, Alpine, SLES, "
                "openSUSE Leap and Tumbleweed, Photon OS, Azure Linux")
_CODENAMES = {"xenial": ("ubuntu", "16.04"), "bionic": ("ubuntu", "18.04"), "focal": ("ubuntu", "20.04"),
              "jammy": ("ubuntu", "22.04"), "noble": ("ubuntu", "24.04"), "plucky": ("ubuntu", "25.04"),
              "questing": ("ubuntu", "25.10"), "stretch": ("debian", "9"), "buster": ("debian", "10"),
              "bullseye": ("debian", "11"), "bookworm": ("debian", "12"), "trixie": ("debian", "13")}

def parse_os(text: str) -> tuple[str, str]:

    """'Ubuntu 22.04.4 LTS', 'rocky 9.3', 'alpine 3.20' or pasted /etc/os-release -> (os id, version).

    Ubuntu versions are cut to major.minor and Debian versions to the major version, the form Trivy's
    security data uses; other systems keep the version as given. Raises InventoryError, with a message
    for the user, when the OS isn't one Trivy supports or no version is given."""

    t = text.strip()
    if "ID=" in t:
        osr = inventory.parse_os_release(t)
        t = f"{osr.get('ID', '')} {osr.get('VERSION_ID', '')}"

    low = t.lower().replace("gnu/linux", " ")
    os_id = next((v for k, v in _OS_ALIASES if re.match(rf"\s*{re.escape(k)}\b", low)), None)
    ver = re.search(r"\d+(?:\.\d+)*", low)
    if not os_id or not ver:
        raise inventory.InventoryError(f"couldn't read the OS from {text!r}; give it like 'ubuntu 22.04' "
                                       f"(supported: {SUPPORTED_OS})")

    v = ver.group(0)
    if os_id == "ubuntu":
        v = ".".join(v.split(".")[:2])
    elif os_id == "debian":
        v = v.split(".")[0]
    return os_id, v

# --------------------------------------------------------------------------- package list parsing

# Package-list line formats: (format, family or ecosystem, regex) in matching order, more specific
# patterns first. deb, rpm and apk are OS package families; pypi and npm are language ecosystems.
# Sample lines:
#   dpkg -l          ii  openssl:amd64  3.0.2-0ubuntu1.10  amd64  Secure Sockets Layer toolkit
#   apt list         openssl/jammy-updates,now 3.0.2-0ubuntu1.10 amd64 [installed]
#   dpkg-query       openssl<TAB>3.0.2-0ubuntu1.10<TAB>amd64<TAB><source><TAB>install ok installed
#   rpm -qa --qf     openssl<TAB>1:3.0.7-24.el9<TAB>x86_64<TAB>openssl-3.0.7-24.el9.src.rpm
#   apk list         dnsmasq-full-2.91-r3 x86_64 {feeds/base/network/services/dnsmasq} (GPL-2.0) [installed]
#                    mtd-27 x86_64 {feeds/base/system/mtd} (GPL-2.0+) [installed]
#   dpkg-query -W    openssl<TAB>3.0.2-0ubuntu1.10
#   apk info -v      musl-1.2.4-r2
#   rpm -qa          bash-5.1.8-6.el9_1.x86_64
#   pip freeze       requests==2.31.0
#   npm              a tree line of npm ls, e.g. "+-- express@4.18.2"
#
# In an apk list line, the package name is everything before the last hyphen that a digit follows,
# and the version everything after it, with its -rN release when it has one: OpenWrt's own packages
# often have none (mtd-27).

_FORMATS = [
    ("dpkg -l", "deb", re.compile(r"^[hi]i\s+([a-z0-9][a-z0-9+.-]*)(?::\S+)?\s+(\S+)\s+(\S+)\s")),
    ("apt list", "deb", re.compile(r"^([a-z0-9][a-z0-9+.-]*)/(\S+)\s+(\S+)\s+(\S+)\s+\[installed")),
    ("dpkg-query", "deb", re.compile(r"^([a-z0-9][a-z0-9+.-]*)\t(\S+)\t(\S+)\t([^\t]*)\t(.*)$")),
    ("rpm -qa --qf", "rpm", re.compile(r"^(\S+)\t(?:(\d+|\(none\)):)?(\S+)\t(\S+)\t(\S+\.src\.rpm|\(none\))$")),
    ("apk list", "apk", re.compile(r"^(\S+)-(\d\S*)\s+(\S+)\s+\{([^}]+)\}.*\[installed")),
    ("dpkg-query -W", "deb", re.compile(r"^([a-z0-9][a-z0-9+.-]*)(?::[a-z0-9-]+)?\t(\S+)$")),
    ("apk info -v", "apk", re.compile(r"^(\S+)-(\d\S*-r\d+)$")),
    ("rpm -qa", "rpm", re.compile(r"^(\S+)-([^-\s]+)-([^-\s]+)\."
                                  r"(noarch|x86_64|i[3-6]86|aarch64|ppc64le|s390x|armv7hl|src)$")),
    ("pip freeze", "pypi", re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)")),
    ("npm", "npm", re.compile(r"^[\s│├└─┬+`|\\-]*(@?[a-z0-9][\w.-]*(?:/[\w.-]+)?)@(\d[\w.+-]*)(?:\s+deduped)?\s*$")),
]

# Formats without source package names. Debian, Ubuntu and Alpine key their security notices on the
# source package, so those names are filled in from the distro's package index (see source_map).
# _EXACT_CMD holds, per family, the command whose output has source names and epochs; warnings
# suggest it. _SRC_RPM splits a source RPM file name into name, version and release.

_NO_SOURCE = {"dpkg -l", "apt list", "dpkg-query -W", "apk info -v"}
_EXACT_CMD = {"deb": "dpkg-query -W -f='${Package}\\t${Version}\\t${Architecture}\\t${Source}\\t${Status}\\n'",
              "apk": "apk list -I",
              "rpm": "rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\n'"}
_SRC_RPM = re.compile(r"^(.+)-([^-]+)-([^-]+)\.src\.rpm$")

# The longest line a distribution's reading rules are tried on (see parse_package_text).

MAX_RULE_LINE = 1000

def parse_package_text(text: str, rules: list[re.Pattern] | None = None) -> dict:

    """Recognise package-manager output line by line. Returns {'os': [...], 'family', 'lang': [...],
    'formats': {format: count}, 'unrecognised': [lines], 'codename': str|None}.

    OS packages are listed once per (name, architecture), language packages once per (ecosystem,
    name, version). 'family' is deb, rpm or apk, 'mixed' when OS packages of several families occur,
    or None without OS packages. 'codename' is the release codename most apt list lines name.

    `rules` are a distribution's reading rules (declared.rules), tried on each line before the built-in
    formats (_FORMATS): the first that matches, with a name and a version, gives an OS package with
    those, the source package its rule names or else the name, and no architecture. Those lines count in
    'formats' as 'plug-in' and don't change 'family', which only the Trivy path uses. A rule is written
    by a plug-in's author and applied to whatever a user sends, so it's tried only on lines of at most
    MAX_RULE_LINE characters, the size of a package line, where a careless rule can't take long."""

    os_pkgs, lang, formats, unrecognised, codenames, families = [], [], {}, [], {}, set()
    seen = set()
    for raw in text.splitlines():

        # Skip blank lines, the headers apt list and dpkg -l print, and rpm's GPG key pseudo-packages.

        line = raw.rstrip()
        if not line.strip() or line.startswith(("Listing...", "Desired=", "| Status=", "|/ Err?", "+++-", "||/",
                                                "gpg-pubkey-")):
            continue

        # A distribution's reading rules come first.

        m = next((m for rx in rules or [] if len(line) <= MAX_RULE_LINE and (m := rx.match(line))
                  and m["name"] and m["version"]), None)
        if m:
            p = {"name": m["name"], "version": m["version"], "arch": "",
                 "src_name": m.groupdict().get("source") or m["name"], "src_version": m["version"]}
            if (p["name"], p["arch"]) not in seen:
                seen.add((p["name"], p["arch"]))
                os_pkgs.append(p)
            formats["plug-in"] = formats.get("plug-in", 0) + 1
            continue

        # The first format that matches decides. A matched line that describes no installed package
        # (_os_package returns None) is dropped: it counts as neither recognised nor unrecognised.
        # Lines no format matches are kept to show the user.

        for fmt, kind, rx in _FORMATS:
            m = rx.match(line)
            if not m:
                continue
            g = m.groups()

            if kind in ("pypi", "npm"):
                key = (kind, g[0].lower(), g[1])
                if key not in seen:
                    seen.add(key)
                    lang.append({"name": g[0], "version": g[1], "ecosystem": kind})
            else:
                p = _os_package(fmt, g, codenames)
                if p is None:
                    break
                if (p["name"], p["arch"]) not in seen:
                    seen.add((p["name"], p["arch"]))
                    os_pkgs.append(p)
                families.add(kind)

            formats[fmt] = formats.get(fmt, 0) + 1
            break
        else:
            unrecognised.append(line.strip())

    family = families.pop() if len(families) == 1 else ("mixed" if families else None)
    codename = max(codenames, key=codenames.get) if codenames else None
    return {"os": os_pkgs, "family": family, "lang": lang, "formats": formats,
            "unrecognised": unrecognised, "codename": codename}

def _os_package(fmt: str, g: tuple, codenames: dict) -> dict | None:

    """One matched OS package line as {name, version, arch, src_name, src_version}, or None to drop
    the line. Formats without a source name give the binary package's name and version as source
    (package_rows fills in the real ones from the distro's package index); formats without an
    architecture assume amd64 (deb) or x86_64 (apk). apt list lines also count the release codenames
    of their suites (jammy-updates counts as jammy) into `codenames`."""

    if fmt == "dpkg -l":
        return {"name": g[0], "version": g[1], "arch": g[2], "src_name": g[0], "src_version": g[1]}

    if fmt == "apt list":
        for suite in g[1].split(","):
            c = suite.split("-")[0]
            if c in _CODENAMES:
                codenames[c] = codenames.get(c, 0) + 1
        return {"name": g[0], "version": g[2], "arch": g[3], "src_name": g[0], "src_version": g[2]}

    # dpkg-query with the full format: only installed packages count, and the Source field is
    # "name" or "name (version)".

    if fmt == "dpkg-query":
        name, version, arch, source, status = g
        if status.split()[-1:] != ["installed"]:
            return None
        m = re.match(r"^(\S+)(?: \((\S+)\))?$", source) if source else None
        return {"name": name, "version": version, "arch": arch,
                "src_name": m.group(1) if m else name, "src_version": (m.group(2) if m else None) or version}

    if fmt == "dpkg-query -W":
        return {"name": g[0], "version": g[1], "arch": "amd64", "src_name": g[0], "src_version": g[1]}

    # rpm with --qf: an epoch of none or 0 is dropped. The source name and version come from the
    # source RPM's file name, with the binary package's epoch.

    if fmt == "rpm -qa --qf":
        name, epoch, vr, arch, srpm = g
        epoch = "" if epoch in (None, "(none)", "0") else epoch
        m = _SRC_RPM.match(srpm)
        return {"name": name, "version": (f"{epoch}:" if epoch else "") + vr, "arch": arch,
                "src_name": m.group(1) if m else name,
                "src_version": (f"{epoch}:" if epoch else "") + (f"{m.group(2)}-{m.group(3)}" if m else vr)}

    if fmt == "rpm -qa":
        name, ver, rel, arch = g
        return {"name": name, "version": f"{ver}-{rel}", "arch": arch, "src_name": name, "src_version": f"{ver}-{rel}"}

    if fmt == "apk list":

        # Alpine gives the origin package ({openssl}); OpenWrt gives a feed path
        # ({feeds/base/network/services/dnsmasq}) whose last part is the source package.

        return {"name": g[0], "version": g[1], "arch": g[2], "src_name": g[3].rsplit("/", 1)[-1],
                "src_version": g[1], "origin_path": g[3]}

    if fmt == "apk info -v":
        return {"name": g[0], "version": g[1], "arch": "x86_64", "src_name": g[0], "src_version": g[1]}
    return None

def os_packages_sbom(label: str, os_id: str, os_ver: str, pkgs: list[dict]) -> dict:

    """CycloneDX for OS packages, shaped like Trivy's own output for that distro family.

    Debian and Ubuntu use inventory.dpkg_inventory_to_cyclonedx. For RPM and apk systems the same layout
    is built here: an operating-system component that tells Trivy which release's security data
    applies, and one library component per package with Trivy's source package properties."""

    family = OS_FAMILY[os_id]
    if family == "deb":
        return inventory.dpkg_inventory_to_cyclonedx(label, {"os_id": os_id, "os_version": os_ver}, pkgs)

    q = urllib.parse.quote
    os_ref, root_ref = str(uuid.uuid4()), str(uuid.uuid4())
    comps = [{"bom-ref": os_ref, "type": "operating-system", "name": os_id, "version": os_ver,
              "properties": [{"name": "aquasecurity:trivy:Class", "value": "os-pkgs"},
                             {"name": "aquasecurity:trivy:Type", "value": os_id}]}]

    refs = []
    for p in pkgs:
        props = [{"name": "aquasecurity:trivy:PkgType", "value": os_id},
                 {"name": "aquasecurity:trivy:SrcName", "value": p["src_name"]}]

        # RPM: the package URL's version is version-release, with the epoch as a qualifier. Its
        # namespace is the OS ID, except for SUSE, where Trivy's own is suse (SLES) or opensuse (openSUSE);
        # with the OS ID there, Trivy finds nothing for a SUSE list. The source version is split into
        # version and release, plus its epoch if any.

        if family == "rpm":
            epoch, vr = p["version"].split(":", 1) if ":" in p["version"] else ("", p["version"])
            s_epoch, s_vr = p["src_version"].split(":", 1) if ":" in p["src_version"] else ("", p["src_version"])
            s_ver, _, s_rel = s_vr.rpartition("-")
            quals = f"arch={q(p['arch'])}&distro={os_id}-{os_ver}" + (f"&epoch={epoch}" if epoch else "")
            ns = {"sles": "suse", "opensuse-leap": "opensuse", "opensuse-tumbleweed": "opensuse"}.get(os_id, os_id)
            purl = f"pkg:rpm/{ns}/{q(p['name'], safe='')}@{q(vr, safe='')}?{quals}"
            props += [{"name": "aquasecurity:trivy:PkgID", "value": f"{p['name']}@{vr}.{p['arch']}"},
                      {"name": "aquasecurity:trivy:SrcVersion", "value": s_ver or s_vr},
                      {"name": "aquasecurity:trivy:SrcRelease", "value": s_rel}]
            if s_epoch:
                props.append({"name": "aquasecurity:trivy:SrcEpoch", "value": s_epoch})
            version = vr
        else:
            # apk: the release (e.g. 3.20) is the package URL's distro qualifier.

            purl = (f"pkg:apk/alpine/{q(p['name'], safe='')}@{q(p['version'], safe='')}"
                    f"?arch={q(p['arch'])}&distro={os_ver}")
            props += [{"name": "aquasecurity:trivy:PkgID", "value": f"{p['name']}@{p['version']}"},
                      {"name": "aquasecurity:trivy:SrcVersion", "value": p["src_version"]}]
            version = p["version"]

        comps.append({"bom-ref": purl, "type": "library", "name": p["name"], "version": version,
                      "purl": purl, "properties": props})
        refs.append(purl)

    deps = ([{"ref": root_ref, "dependsOn": [os_ref]}, {"ref": os_ref, "dependsOn": refs}]
            + [{"ref": r, "dependsOn": []} for r in refs])
    return inventory.cyclonedx(label, comps, deps, root_ref)

# ---- source package names from the distro's own package index (cached on disk for a day)

# Source maps are kept in memory and in /data/cache/source-maps/<os id>-<version>.json. _source_lock
# covers all of source_map, downloads included: concurrent checks of one release download its indexes
# once, and checks of other releases wait meanwhile.

SOURCE_CACHE = Path(os.environ.get("DATA_DIR", "/data")) / "cache" / "source-maps"
_source_maps: dict = {}
_source_lock = threading.Lock()

# How long, in seconds, source_map waits on a package index (INDEX_TIMEOUT_SECONDS, default 10). urllib
# gives this time to the connection to each of the mirror's addresses in turn, so an address that never
# answers costs this long before the next is tried, and then to each wait for data, not to the whole
# download. An index that doesn't arrive in time is a failed download (see source_map): the check
# warns, and its packages keep their own names as source names, so their findings can be missed. So a
# short value suits only a fast, reliable connection.

INDEX_TIMEOUT_SECONDS = float(os.environ.get("INDEX_TIMEOUT_SECONDS") or 10)

def _index_sources(os_id: str, os_ver: str) -> list[str] | None:

    """URLs of the package indexes that list source package names: for Ubuntu and Debian, the
    Packages.xz of every component in the release, -updates and -security suites; for Alpine, the
    APKINDEX of main and community. Only the amd64 (x86_64) indexes are read, so a package that only
    exists for other architectures keeps its own name as source name. None for other systems and for
    Ubuntu or Debian versions without a known codename."""

    if os_id == "ubuntu":
        code = next((c for c, (d, v) in _CODENAMES.items() if d == "ubuntu" and v == os_ver), None)
        if not code:
            return None
        return [f"https://archive.ubuntu.com/ubuntu/dists/{s}/{c}/binary-amd64/Packages.xz"
                for s in (code, f"{code}-updates") for c in ("main", "restricted", "universe", "multiverse")] + \
               [f"https://security.ubuntu.com/ubuntu/dists/{code}-security/{c}/binary-amd64/Packages.xz"
                for c in ("main", "restricted", "universe", "multiverse")]

    if os_id == "debian":
        code = next((c for c, (d, v) in _CODENAMES.items() if d == "debian" and v == os_ver), None)
        if not code:
            return None
        comps = ("main", "contrib", "non-free", "non-free-firmware")
        return [f"https://deb.debian.org/debian/dists/{s}/{c}/binary-amd64/Packages.xz"
                for s in (code, f"{code}-updates") for c in comps] + \
               [f"https://security.debian.org/debian-security/dists/{code}-security/{c}/binary-amd64/Packages.xz"
                for c in comps]

    if os_id == "alpine":
        branch = "v" + ".".join(os_ver.split(".")[:2])
        return [f"https://dl-cdn.alpinelinux.org/alpine/{branch}/{r}/x86_64/APKINDEX.tar.gz"
                for r in ("main", "community")]
    return None

def source_map(os_id: str, os_ver: str) -> tuple[dict | None, int]:

    """({binary package: (source name, explicit source version or None, indexed binary version)} for
    packages whose source differs from their name, or None if the index isn't available; and how many of
    the release's indexes couldn't be downloaded.

    An index the mirror doesn't have (HTTP 404, e.g. a component that doesn't exist for this release) is
    skipped and isn't a failure. Any other failure to download one (a timeout, a connection error, another
    HTTP error) counts: the map is made from the indexes that arrived, None when none did, and isn't
    cached, so the next call downloads them all again. A complete map is cached for a day in memory and on
    disk. Later suites overwrite earlier ones' entries, so -updates and -security win over the release
    itself."""

    key = f"{os_id}-{os_ver}"
    with _source_lock:
        hit = _source_maps.get(key)
        if hit and time.time() - hit[0] < 86400:
            return hit[1], 0

        path = SOURCE_CACHE / f"{key}.json"
        if path.exists() and time.time() - path.stat().st_mtime < 86400:
            smap = {k: tuple(v) for k, v in json.loads(path.read_text()).items()}
            _source_maps[key] = (time.time(), smap)
            return smap, 0

        urls = _index_sources(os_id, os_ver)
        if not urls:
            return None, 0

        smap, fetched, failed = {}, 0, 0
        for url in urls:
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": core.USER_AGENT}),
                                            timeout=INDEX_TIMEOUT_SECONDS) as r:
                    blob = r.read()
            except urllib.error.HTTPError as e:
                if e.code != 404:
                    failed += 1
                continue
            except Exception:
                failed += 1
                continue

            fetched += 1
            if url.endswith(".tar.gz"):
                with tarfile.open(fileobj=io.BytesIO(blob)) as tf:
                    text = tf.extractfile("APKINDEX").read().decode("utf-8", "replace")
                _parse_apkindex(text, smap)
            else:
                _parse_packages(lzma.decompress(blob).decode("utf-8", "replace"), smap)

        if not fetched:
            return None, failed
        if failed:
            return smap, failed

        SOURCE_CACHE.mkdir(parents=True, exist_ok=True)
        core.atomic_write(path, json.dumps(smap), 0o644)
        _source_maps[key] = (time.time(), smap)
        return smap, 0

def _parse_packages(text: str, smap: dict) -> None:

    """Add the stanzas of a Debian Packages file whose Source names another package, or gives an
    explicit source version, to smap as {package: (source, source version or None, package version)}."""

    for stanza in text.split("\n\n"):
        f = dict(line.split(": ", 1) for line in stanza.splitlines() if ": " in line and line[:1] not in " \t")
        src = f.get("Source")
        if f.get("Package") and src:
            m = re.match(r"^(\S+)(?: \((\S+)\))?$", src)
            if m and (m.group(1) != f["Package"] or m.group(2)):
                smap[f["Package"]] = (m.group(1), m.group(2), f.get("Version", ""))

def _parse_apkindex(text: str, smap: dict) -> None:

    """Add the APKINDEX entries whose origin (o:) differs from the package name (P:) to smap as
    {package: (origin, None, version)}."""

    for stanza in text.split("\n\n"):
        f = dict(line.split(":", 1) for line in stanza.splitlines() if len(line) > 2 and line[1] == ":")
        if f.get("P") and f.get("o") and f["o"] != f["P"]:
            smap[f["P"]] = (f["o"], None, f.get("V", ""))

# ---- RPM version comparison (rpm -qa hides epochs)

def _rpm_cmp(a: str, b: str) -> int:

    """rpmvercmp: compare two version (or release) strings.

    Returns -1, 0 or 1. Both strings are compared token by token: runs of digits, runs of letters,
    '~' and '^'; any other character only separates tokens."""

    sa = re.findall(r"~|\^|\d+|[A-Za-z]+", a)
    sb = re.findall(r"~|\^|\d+|[A-Za-z]+", b)
    while sa or sb:
        x, y = (sa.pop(0) if sa else None), (sb.pop(0) if sb else None)

        # '~' sorts before anything, even the end of the string: 1.0~rc1 < 1.0.

        if "~" in (x, y):
            if x != y:
                return -1 if x == "~" else 1
            continue

        # '^' sorts after the end of the string but before anything else: 1.0 < 1.0^git1 < 1.0.1.

        if "^" in (x, y):
            if x is None:
                return -1
            if y is None:
                return 1
            if x != y:
                return -1 if x == "^" else 1
            continue

        # Otherwise the string with tokens left is newer (1.0a > 1.0), a number is newer than letters,
        # numbers compare numerically and letters alphabetically.

        if x is None:
            return -1
        if y is None:
            return 1

        if x.isdigit() and y.isdigit():
            c = (int(x) > int(y)) - (int(x) < int(y))
        elif x.isdigit() or y.isdigit():
            return 1 if x.isdigit() else -1
        else:
            c = (x > y) - (x < y)
        if c:
            return c
    return 0

def _hidden_epoch_fixed(r: dict) -> bool:

    """True if an rpm -qa finding is only 'affected' because the installed epoch wasn't shown.

    rpm -qa prints no epochs, so installed 3.5.9 looks older than a fix at 1:3.0.1. Such a finding
    counts as already fixed when the installed version-release, compared without epochs, is at or
    above the first fixed version Trivy gives that carries an epoch (Trivy can list several)."""

    if r["class"] != "os-pkgs" or ":" in r["installed"]:
        return False
    fixed = next((x.strip().split(":", 1)[1] for x in r["fixed"].split(",") if ":" in x), None)
    if fixed is None:
        return False
    iv, _, ir = r["installed"].rpartition("-")
    fv, _, fr = fixed.rpartition("-")
    c = _rpm_cmp(iv, fv)
    return c > 0 or (c == 0 and _rpm_cmp(ir, fr) >= 0)

def check_packages(text: str, os_text: str, label: str, kev: dict, token: str,
                   include_critical: bool = True) -> dict:

    """Parse package-manager output and build its must-fix report. Raises InventoryError with a
    message meant for the user when the input can't be used. Lists from an OS that Trivy has no
    security data for (e.g. OpenWrt) are checked by upstream name and version instead, with the
    products its packagers declare (declared.py)."""

    # An OS that's given but unknown to Trivy means matching by name, and the distribution whose plug-in
    # or data file names that OS, if any (declared.distro_for_os), gives the reading rules for its list
    # and the packages' declared products. An OpenWrt list means matching by name even without an OS,
    # OpenWrt being the distribution: its apk lists name their feeds, and Trivy has no OpenWrt data. A
    # list from an OS Trivy supports never gets this far, whatever a plug-in names, so it never uses a
    # plug-in's rules.

    other = _unsupported_os(os_text)
    parsed, distro = None, None
    if other:
        distro = declared.distro_for_os(other)
    else:
        parsed = parse_package_text(text)
        if any(p.get("origin_path", "").startswith("feeds/") for p in parsed["os"]):
            other, distro = "OpenWrt", "openwrt"

    # Matching by name. The list is read with its distribution's reading rules, if it has any (an OpenWrt
    # list read by its feeds/ origins again, which OpenWrt's rule reads the same way), and refused, naming
    # the distribution's list command if it has one, when nothing in it can be read. OS packages become
    # their source package names with upstream versions (_upstream_items), each checked with its
    # distribution's declared products, merged as the distribution says (_declared), and the report warns
    # that backported fixes aren't visible this way. Their names are package names, not typos (libubox,
    # uhttpd), so they aren't guessed at (correct=False).

    if other:
        rules = declared.rules(distro) if distro else []
        if rules or parsed is None:
            parsed = parse_package_text(text, rules)
        if not parsed["os"] and not parsed["lang"]:
            command = declared.list_command(distro) if distro else ""
            raise inventory.InventoryError("no packages recognised in the list" + (
                f". List this system's installed packages with: {command}" if command else ""))
        items = _upstream_items(parsed)

        warnings = [f"{other} isn't supported by Trivy, so packages were matched by upstream name and version "
                    "in NVD. That's less precise: fixes the distribution backported aren't visible, and "
                    "distribution-specific packages can't be checked."]
        if parsed["unrecognised"]:
            warnings.append(f"{len(parsed['unrecognised'])} lines weren't recognised and were skipped, "
                            f"e.g.: {'; '.join(parsed['unrecognised'][:5])}")
        return check_software(items, label, kev, token, include_critical,
                              source=f"{other} package list, matched by name", warnings=warnings, correct=False,
                              distro=distro)

    rows, warnings, os_name, source = package_rows(text, os_text, label, token)
    return reporting.build_host_report(label, rows, kev, source=source, os_name=os_name,
                                       warnings=warnings, include_critical=include_critical)

def list_command(os_text: str) -> str:

    """The list command of the distribution an OS text names (declared.list_command), or '': for an empty
    text; for an OS Trivy supports, given with or without its version, which is decided before any plug-in
    is looked at; and for an OS no distribution names. It never raises."""

    try:
        other = _unsupported_os(os_text)
    except inventory.InventoryError:
        return ""
    distro = declared.distro_for_os(other) if other else None
    return declared.list_command(distro) if distro else ""

def _unsupported_os(os_text: str) -> str | None:

    """The OS name if one was given but Trivy has no security data for it (e.g. 'OpenWrt 24.10').
    A supported distribution given without a version (e.g. 'ubuntu') raises parse_os's error, which
    asks for the version, rather than being treated as unsupported."""

    if not os_text.strip():
        return None
    try:
        parse_os(os_text)
        return None
    except inventory.InventoryError:
        low = os_text.lower().replace("gnu/linux", " ")
        if "ID=" not in os_text and any(re.match(rf"\s*{re.escape(k)}\b", low) for k, _ in _OS_ALIASES):
            raise

        # parse_os rejected it: make a short name for the report from the text (from NAME and
        # VERSION_ID for os-release text), keeping only letters, digits, '.', '-' and spaces.

        t = os_text
        if "ID=" in t:
            osr = inventory.parse_os_release(t)
            t = f"{osr.get('NAME') or osr.get('ID', '')} {osr.get('VERSION_ID', '')}"
        name = re.sub(r"\s+", " ", re.sub(r"[^A-Za-z0-9. -]", " ", t)).strip()
        return name[:40] or None

def _upstream_version(v: str) -> str:

    """Distribution package version -> upstream version: '1:2.3.4-1ubuntu2' -> '2.3.4',
    '3.0.15-r1' -> '3.0.15', '9.6_p1-r0' -> '9.6p1', '2024.09.08~6f2e9c9-r1' -> '2024.09.08'."""

    # Drop the epoch, an apk release (-rN), anything from '~' on and a _git snapshot suffix, and turn
    # apk's _pN patch suffix into pN.

    v = v.split(":", 1)[1] if re.match(r"^\d+:", v) else v
    v = re.sub(r"-r\d+$", "", v).split("~")[0]
    v = re.sub(r"_git\d+.*$", "", v)
    v = re.sub(r"_p(\d+)", r"p\1", v)

    # Whatever follows the last '-' is a Debian revision or an RPM release.

    if "-" in v:
        v = v.rsplit("-", 1)[0]
    return v

def _upstream_items(parsed: dict) -> list[dict]:

    """Name/version items for matching by name: OS packages by source package name and upstream
    version, once per (name, version); language packages with their ecosystem as Match, so Trivy
    checks them. At most 600 items."""

    items, seen = [], set()
    for p in parsed["os"]:

        # Kernel modules are covered by the kernel and web UI parts (luci-*) aren't in NVD, so both
        # are skipped. Kernel packages are looked up as the Linux kernel.

        name = p["src_name"] or p["name"]
        if name.startswith(("kmod-", "luci-", "kernel-module")):
            continue
        if name in ("kernel", "linux", "linux-image"):
            name = "linux kernel"

        version = _upstream_version(p["version"])
        if (name.lower(), version) not in seen:
            seen.add((name.lower(), version))
            items.append({"name": name, "version": version})

    for p in parsed["lang"]:
        items.append({"name": p["name"], "version": p["version"], "match": p["ecosystem"]})
    return items[:600]

def package_rows(text: str, os_text: str, label: str, token: str) -> tuple[list[dict], list[str], str | None, str]:

    """Findings for package-manager output: (rows, warnings, os name, source description)."""

    parsed = parse_package_text(text)
    if not parsed["os"] and not parsed["lang"]:
        raise inventory.InventoryError(
            "no packages recognised. Supported: apt list --installed, dpkg -l, dpkg-query, rpm -qa, "
            "apk info -v / apk list -I, pip freeze, npm ls (name@version). For hand-written lists use check_software.")

    rows, warnings, os_name = [], [], None
    if parsed["os"]:

        # OS packages need the OS and release: from os_text, or else from the codename of apt list's
        # suites, with a warning. The packages must all be of one family, the OS's.

        if parsed["family"] == "mixed":
            raise inventory.InventoryError("the list mixes package formats from different Linux families; "
                                           "send one machine's list at a time")

        if os_text:
            os_id, os_ver = parse_os(os_text)
        elif parsed["codename"]:
            os_id, os_ver = _CODENAMES[parsed["codename"]]
            warnings.append(f"OS not given; assumed {os_id} {os_ver} from the package suites ({parsed['codename']}).")
        else:
            raise inventory.InventoryError(
                "these are OS packages, so the OS and version are needed for accurate results "
                f"(e.g. os='ubuntu 22.04'; run `cat /etc/os-release` on the machine). Supported: {SUPPORTED_OS}")

        if OS_FAMILY[os_id] != parsed["family"]:
            raise inventory.InventoryError(f"the packages look like {parsed['family']} packages but the OS is {os_id}")
        os_name = f"{os_id} {os_ver}"

        # Formats without source names: look them up in the distro's package index for packages
        # whose source name is still their own. The index's explicit source version is used only when
        # it lists the same binary version as installed; otherwise the binary's version is assumed. The
        # report warns when none of the release's indexes could be downloaded, and when some couldn't.

        if _NO_SOURCE & set(parsed["formats"]):
            smap, failed = source_map(os_id, os_ver)
            if smap is None:
                warnings.append(f"Couldn't load the {os_id} {os_ver} package index to find source package "
                                f"names, so many issues may be missed. For exact results use: "
                                f"`{_EXACT_CMD[parsed['family']]}`")
            else:
                if failed:
                    warnings.append(f"Couldn't download {failed} of the {os_id} {os_ver} package indexes, so some "
                                    f"source package names are missing and some issues may be missed. Check again "
                                    f"later, or for exact results use: `{_EXACT_CMD[parsed['family']]}`")
                for p in parsed["os"]:
                    s = smap.get(p["name"]) if p["src_name"] == p["name"] else None
                    if s:
                        p["src_name"] = s[0]
                        p["src_version"] = s[1] if s[1] and s[2] == p["version"] else p["version"]

        # Scan with Trivy. For rpm -qa lists, drop findings that only exist because the epoch wasn't
        # shown, and say how many were dropped.

        rows += inventory.scan_sbom(os_packages_sbom(label, os_id, os_ver, parsed["os"]))
        if "rpm -qa" in parsed["formats"]:
            before = len(rows)
            rows = [r for r in rows if not _hidden_epoch_fixed(r)]
            warnings.append("`rpm -qa` doesn't show version epochs, so versions were compared without them"
                            + (f" ({before - len(rows)} findings already fixed were dropped)"
                               if before > len(rows) else "")
                            + f". For exact results use: `{_EXACT_CMD['rpm']}`")

    # Language packages (pip freeze, npm ls) go to Trivy as package URLs.

    if parsed["lang"]:
        items = [software_list.classify_software(p["name"], p["version"], p["ecosystem"]) for p in parsed["lang"]]
        lang_rows, _ = software_list.scan_software_list(items, token)
        rows += lang_rows

    if parsed["unrecognised"]:
        sample = "; ".join(parsed["unrecognised"][:5])
        warnings.append(f"{len(parsed['unrecognised'])} lines weren't recognised and were skipped, e.g.: {sample}")
    counts = ", ".join(f"{n} from {f}" for f, n in parsed["formats"].items())
    return rows, warnings, os_name, f"pasted package list ({counts})"

# --------------------------------------------------------------------------- products (hand-written lists)

def resolve_product(name: str, version: str, correct: bool = True) -> tuple[list[tuple[str, bool]], str]:

    """NVD products to check for a software name, as [(cpe base, primary)], and how they were found:
    the learned name map first (names Claude or you mapped, e.g. FortiGate -> FortiOS); then, with
    VULNCHECK_PAID on, VulnCheck's identification of the name (_identify), followed by the search
    candidates not already among its products; otherwise every plausible match from free-text search
    of NVD's product dictionary. Primary products are matched by version range; secondary ones only
    on an exact dictionary version (see products.candidates). With `correct`, a name the name map
    doesn't have may then be taken as a guessed name, whose products are returned instead (_guess).

    The description says how sure the match is: 'name map (...)' and 'identify: <product> (exact
    match)' are settled, 'identify: <product> (inference)' and 'search: <title>' are guesses. For a
    guessed name it starts 'a guess: <name> taken as <guessed name>; ' and goes on with how the
    guessed name's products were found; when a joined name's products were added to the name's own,
    it ends '; also as <joined name>'."""

    found, how, _ = _resolve(name, version, correct)
    return found, how

def _resolve(name: str, version: str, correct: bool, distro: str | None = None
             ) -> tuple[list[tuple[str, bool]], str, str | None]:

    """resolve_product's answer and the guessed name, or None when the name wasn't taken as one (also
    when a joined name's products were only added to its own). With `distro`, the name is a package of
    that distribution's list, and the products its packagers declare for it are primary candidates too
    (_declared), unless the name is mapped."""

    # Rebuild the index in the background if it's missing or more than a week old; the current index
    # keeps serving meanwhile. Mapped and identified names don't need the index, so they work even
    # while it's first being built.

    products.ensure_index(background=True)
    mapped = name_map.get(name)
    if mapped:
        return [(c, True) for c in mapped["cpes"]], f"name map ({mapped['by']}, {mapped['date']})", None

    # VulnCheck's identification comes first: an exact match is a primary candidate, an inference a
    # secondary one, following VulnCheck's own confidence: an inference is its likely match rather than a
    # certain one. A product that search also finds is primary if search makes it so, so identification only
    # ever adds or promotes candidates and never checks a product less than search alone would. The
    # search candidates not already among them follow. Without an answer, search alone runs.

    found = _identify(name, version) if vulncheck.paid_on() else []
    cands = products.candidates(name, version) if products.ready() else []
    if found:
        primary = {c["cpe"] for c in cands if c["primary"]}
        answer = ([(c, exact or c in primary) for c, exact in found]
                  + [(c["cpe"], c["primary"]) for c in cands if c["cpe"] not in dict(found)],
                  f"identify: {found[0][0].split(':', 3)[3]} ({'exact match' if found[0][1] else 'inference'})")
    elif not products.ready():
        answer = [], "the NVD product index is still being built"
    elif not cands:
        answer = [], "no match in NVD's product dictionary"
    else:
        answer = [(c["cpe"], c["primary"]) for c in cands], f"search: {cands[0]['title']}"

    # A package of a distribution's list gets its declared products, merged as the distribution says. With
    # `correct`, a guessed name's answer replaces the name's own, or extends it, when there is one.

    if distro:
        answer = _declared(distro, name, answer)
    guess = _guess(name, version, answer) if correct else None
    return guess or (*answer, None)

def _declared(distro: str, name: str, answer: tuple[list[tuple[str, bool]], str], setting: str | None = None
              ) -> tuple[list[tuple[str, bool]], str]:

    """An answer (products, how they were found) combined with the products the distribution's packagers declare
    for the package (declared.products_for), as the distribution's merge says (declared.setting), or as
    `setting` says when it's given (plugin_compare.py compares them). A package without a declaration keeps its
    answer, whatever the merge.

    - add: the declared products are primary candidates: one that isn't among the products is added, and one
      there as secondary becomes primary. The description then ends '; declared by <distribution> (<release>):
      <vendor:product>, ...', naming those.
    - prefer: as add, and every other product that's primary but not named exactly like the package
      (products.named_exactly: curl:curl for curl) becomes secondary, counting only when NVD's dictionary has the
      version; a namesake search picked (the 7-Zip-zstd plug-in for zstd) then drops out. The description ends
      '; declared by <distribution> (<release>): <vendor:product>, ...', naming every declared product, and,
      when any product became secondary, '; other guesses on their exact version only: <vendor:product>, ...'.
    - replace: the declared products alone, primary; the description is 'declared by <distribution> (<release>):
      <vendor:product>, ...', followed, when the answer had products, by ', in place of <its description>'.

    An answer the merge doesn't change keeps its description too. add is the default because it never takes a
    product away: a packager may declare one of several product IDs NVD files the software's CVEs under, and the
    data files are refreshed unattended; a plug-in chooses prefer or replace for a system whose search guesses
    are worth less than its declarations."""

    found, how = answer
    ids = declared.products_for(distro, name)
    if not ids:
        return answer
    merge = setting or declared.setting(distro)

    def declared_by(chosen: list[str]) -> str:
        releases = ", ".join(dict.fromkeys(r for p in chosen for r in ids[p] if r))
        return (f"declared by {declared.DISPLAY_NAMES.get(distro, distro)}" + (f" ({releases})" if releases else "")
                + ": " + ", ".join(p.split(":", 3)[3] for p in chosen))

    if merge == "replace":
        alone = [(p, True) for p in ids]
        if dict(alone) == dict(found):
            return answer
        return alone, declared_by(list(ids)) + (f", in place of {how}" if found else "")

    # add and prefer: the declared products primary; with prefer, the other primary products not named like the
    # package secondary.

    both = dict(found)
    new = [p for p in ids if not both.get(p)]
    for p in new:
        both[p] = True
    lowered = [p for p, primary in both.items()
               if merge == "prefer" and primary and p not in ids and not products.named_exactly(name, p)]
    for p in lowered:
        both[p] = False
    if not new and not lowered:
        return answer
    if merge == "add":
        return list(both.items()), f"{how}; {declared_by(new)}"
    return list(both.items()), (f"{how}; {declared_by(list(ids))}" + (
        f"; other guesses on their exact version only: {', '.join(p.split(':', 3)[3] for p in lowered)}"
        if lowered else ""))

def _looked_up(found: list[tuple[str, bool]], version: str) -> list[str]:

    """The products a check of these candidates would look up: the primary ones, and the secondary
    ones whose version NVD's dictionary has (matching.product_cves skips the others)."""

    return [b for b, primary in found if primary or products.has_version(b, version)]

def _guess(name: str, version: str, answer: tuple[list[tuple[str, bool]], str]
           ) -> tuple[list[tuple[str, bool]], str, str | None] | None:

    """A guessed name for a name NVD may not know as written, with its answer: (products, how they were
    found, the guessed name), or None. `answer` is the name's own (products, how they were found). A
    joined name that only adds products to the name's own gives (both together, how, None) instead.

    Guesses come from products.py (spelling.py), each the name's words with a change: two neighbouring
    words joined into a word NVD knows ('Elastic Search' -> 'elasticsearch'), a word NVD doesn't know
    split into two it does ('GoogleChrome' -> 'google chrome'), or words NVD doesn't know corrected to
    the nearest it does ('Log4jj' -> 'log4j'). They're tried in this order, and the first whose answer
    has a product a check would look up (_looked_up) is taken:
    1. joining, when the name's own answer has nothing to look up, or has no product the name names
       exactly (products.named_exactly) and the joined name's answer does. When the name's own answer
       has something to look up, the joined name doesn't replace it: what the name finds as written is
       kept, and the joined name's products are added to it, a product primary if either answer has it
       so, with '; also as <joined name>' after how the name's own were found. That's no guessed name,
       since the name's own products are still checked ('Red Hat Enterprise Linux' as written finds
       the EUS, AUS and x86_64 editions, and 'redhat enterprise linux' adds redhat:enterprise_linux). A
       join that adds nothing a check would look up leaves the name as written. Either way nothing more
       is tried;
    2. splitting, when the split name's answer has a product it names exactly;
    3. the typo correction;
    4. splitting.
    So correction and splitting change only words NVD doesn't know, and a correctly spelt name is only
    taken as a guessed name when it has nothing to look up as written. A guessed name is resolved as any
    name is (the name map, VulnCheck's identification, search), without guessing again."""

    found, how = answer
    looked = _looked_up(found, version)
    tries = [] if looked and any(products.named_exactly(name, b) for b in looked) else [(products.join, bool(looked))]
    tries += [(products.split, True), (products.correct, False), (products.split, False)]
    for guess, exactly in tries:
        guessed = guess(name)
        if not guessed:
            continue
        g_found, g_how, _ = _resolve(guessed, version, False)
        g_looked = _looked_up(g_found, version)
        if g_looked and (not exactly or any(products.named_exactly(guessed, b) for b in g_looked)):
            if guess is products.join and looked:
                both = dict(found)
                for b, primary in g_found:
                    both[b] = both.get(b, False) or primary
                if set(_looked_up(list(both.items()), version)) == set(looked):
                    return None
                return list(both.items()), f"{how}; also as {guessed}", None
            return g_found, f"a guess: {name} taken as {guessed}; {g_how}", guessed
    return None

def _identify(name: str, version: str) -> list[tuple[str, bool]]:

    """VulnCheck's identification of a software name (/v3/identify, a paid endpoint, cached 12 hours by
    vulncheck.vulncheck_get) as [(product ID, exact match)], exact matches first; [] without an answer or
    on any error, such as a token whose plan lacks it.

    The name is sent alone, which identifies most products exactly. When that gets no answer and the
    name has several words, it's sent again with the first word as the vendor and the rest as the
    product, which finds names such as 'Microsoft Office Professional Plus 2021', as inferences.
    Sending the vendor with the whole name instead would turn exact matches into inferences."""

    words = name.split()
    queries = [{"product": name}] + ([{"vendor": words[0], "product": " ".join(words[1:])}] if len(words) > 1 else [])
    for q in queries:
        try:
            d = vulncheck.vulncheck_get("/v3/identify", {**q, **({"version": version} if version else {})},
                                        os.environ.get("VULNCHECK_API_TOKEN", ""))
        except Exception:
            return []

        # The answer is a list of identities, each with CPE names and how each was found
        # (confidence.source: 'exact_match' or 'inference'). A product named both ways counts as exact.

        found: dict[str, bool] = {}
        for item in d if isinstance(d, list) else [d]:
            for c in ((item or {}).get("identifiers") or {}).get("cpe") or []:
                pid = ":".join(str(c.get("value", "")).split(":")[:5])
                if pid.count(":") == 4:
                    found[pid] = found.get(pid, False) or (c.get("confidence") or {}).get("source") == "exact_match"
        if found:
            return sorted(found.items(), key=lambda x: not x[1])
    return []

def resolve_items(items: list[dict], token: str, correct: bool = True, distro: str | None = None) -> list[dict]:

    """[{'name', 'version', 'match'?}] -> classified items; entries without a match are identified
    by name (name map, then every plausible NVD search candidate), with `distro` get the products that
    distribution's packagers declare for them (they're packages of its list, see _resolve), and with
    `correct` may be taken as a guessed name (resolve_product).

    Only entries with a version are identified, and only with a VulnCheck token. The first product
    found becomes the item's ref; all of them go into refs, as full CPE names with the version and
    their primary flag. display_match records how they were found, for the coverage table, and guessed
    the guessed name the products are those of, or None."""

    # Names are identified six at a time: with VULNCHECK_PAID on, each may need a VulnCheck request
    # (/v3/identify), which vulncheck.vulncheck_get's throttle still spaces.

    entries = [tuple(str(it.get(k) or "").strip() for k in ("name", "version", "match")) for it in items]
    with ThreadPoolExecutor(max_workers=6) as pool:
        answers = list(pool.map(lambda e: _resolve(e[0], e[1], correct, distro) if not e[2] and e[1] and token
                                else None, entries))

    resolved = []
    for (name, version, match), answer in zip(entries, answers):
        if answer is not None:
            found, how, guessed = answer
            if found:
                item = software_list.classify_software(name, version, found[0][0])
                item["refs"] = [(software_list.classify_software(name, version, b)["ref"], primary) for b, primary in found]
                item["display_match"] = how
            else:
                item = software_list.classify_software(name, version, "")
                item["result"] = (f"not checked: {how}. If it's known under another name, find its NVD product "
                                  "with find_product and save it with remember_product")
            item["guessed"] = guessed
            resolved.append(item)
        else:
            resolved.append(software_list.classify_software(name, version, match))
    return resolved

def check_software(items: list[dict], label: str, kev: dict, token: str, include_critical: bool = True,
                   source: str = "hand-written list", warnings: list[str] | None = None,
                   include_all: bool = False, correct: bool = True, distro: str | None = None) -> dict:

    """items: [{'name', 'version', 'match'?}] from a hand-written list. include_all also lists every
    other CVE found (see reporting.build_host_report). correct lets a misspelt or misspaced name be
    taken as a guessed name (resolve_items), which the report shows apart. distro, for the packages of a
    distribution's list (check_packages), checks them with the products its packagers declare (_declared).

    Returns the must-fix report; its source line says how many entries could actually be checked."""

    rows, coverage = software_list.scan_software_list(resolve_items(items, token, correct, distro), token)
    checked = sum(1 for c in coverage if str(c["result"]).startswith("checked"))
    return reporting.build_host_report(label, rows, kev, source=f"{source} ({checked} of {len(items)} entries checked)",
                                       software_list=coverage, include_critical=include_critical, warnings=warnings,
                                       include_all=include_all)

def find_product(name: str, candidates: list[str], token: str, version: str = "") -> str:

    """Free-text search of NVD's product dictionary (like apt search), plus verification of any
    candidate IDs proposed by the caller (cpe:2.3:<part>:<vendor>:<product>)."""

    # The products a check would use, found as a check finds them (_resolve, as for resolve_product: the
    # name map, VulnCheck's identification, search, and a guessed name for a misspelt or misspaced one), with how
    # they were found and secondary ones marked; then, from the local index, a table of the ten best
    # search results, for the guessed name if there is one.

    lines = [f"Product search for {name!r}" + (f" version {version}" if version else ""), ""]
    found, how, guessed = _resolve(name, version, True)
    if found:
        lines.append(f"Would be checked ({how}): "
                     + ", ".join(c + ("" if primary else " (exact version only)") for c, primary in found))

    if products.ready():
        lines += [""] + ([f"Search results for {guessed!r}, the name it was taken as:", ""] if guessed else [])
        lines += ["| Product ID | Title | Versions in NVD | " + ("Has this version | " if version else "")
                  + "Note |",
                  "|---|---|---|" + ("---|" if version else "") + "---|"]

        for r in products.search(guessed or name, version, limit=10):
            note = ("deprecated" + (f"; now {r['replaced_by']}" if r["replaced_by"] else "")) if r["deprecated"] else ""
            has = (" yes |" if r["has_version"] else " no |") if version else ""
            lines.append(f"| {r['cpe']} | {r['title']} | {r['versions']} |{has} {note} |")
        lines.append("")
    else:
        lines.append("(The product index is still being built; only candidate IDs can be checked right now.)")

    # Verify each proposed ID against NVD itself rather than the local index, so this works while the
    # index is being built. An ID must start cpe:2.3:<a|o|h>:<vendor>:<product>; any further fields are
    # ignored. A known product is shown with its number of dictionary entries and, from the first 50
    # of them, a title, up to eight versions (the last in sorted order) and, if all are deprecated,
    # their replacements.

    tried = list(dict.fromkeys(c.strip().rstrip(":") for c in candidates))
    for c in tried:
        parts = c.split(":")
        if len(parts) < 5 or parts[:2] != ["cpe", "2.3"] or parts[2] not in ("a", "o", "h"):
            lines.append(f"- {c}: not a valid product ID (use cpe:2.3:<a|o|h>:<vendor>:<product>)")
            continue

        try:
            d = vulncheck.nvd_get("cpes/2.0", {"cpeMatchString": ":".join(parts[:5]), "resultsPerPage": 50}, token)
        except Exception as e:
            lines.append(f"- {c}: lookup failed ({e})")
            continue
        total = int(d.get("totalResults") or 0)
        if not total:
            lines.append(f"- {c}: not in NVD")
            continue

        prods = d.get("products") or []
        title = ((prods[0].get("cpe") or {}).get("titles") or [{}])[0].get("title", "") if prods else ""
        versions = sorted({p["cpe"]["cpeName"].split(":")[5] for p in prods if "cpe" in p} - {"*", "-"})[-8:]
        status = ""
        if prods and all((p.get("cpe") or {}).get("deprecated") for p in prods):
            repl = {":".join(x["cpeName"].split(":")[:5]) for p in prods
                    for x in (p.get("cpe") or {}).get("deprecatedBy") or [] if x.get("cpeName")}
            status = " (deprecated" + (f"; NVD now uses {', '.join(sorted(repl))}" if repl else "") + ")"
        lines.append(f"- **{':'.join(parts[:5])}**{status}: {total} dictionary entries, e.g. {title!r}; "
                     f"versions include {', '.join(versions)}")

    lines += ["", "Use the right product ID as `match` in check_software. If none fits, propose likely IDs "
                  "(cpe:2.3:a:<vendor>:<product>) as candidates and call find_product again to verify them."]
    return "\n".join(lines)
