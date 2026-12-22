"""Package inventories and Trivy scans.

- Package inventories: the dpkg inventory format that send-inventory.sh sends, and CycloneDX or SPDX
  SBOMs. A dpkg inventory becomes a CycloneDX SBOM shaped like Trivy's own output, so that Trivy
  applies the distribution's security data as it does in an image scan.
- Trivy client scans against the Trivy server, in a compact tab-separated format: of an SBOM, of a
  system's package database, and of an image of the Docker daemon on this host, through the Docker proxy.

Terms used in this module:
- finding (row): one CVE affecting one package or product, a dict with the ROW_FIELDS keys

Python 3.10+ standard library only.
"""

from __future__ import annotations

import datetime as dt
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import urllib.parse
import uuid
from pathlib import Path

import containers
import core

# Trivy prints one tab-separated line per finding with this template (much smaller than its JSON).
# ROW_FIELDS names the fields in the order the template prints them. The CVE's title has its tabs and
# line breaks turned into spaces, so that a title can't split a line or a field.
#
# The last field, named_cves, is for a finding Trivy names by a GHSA number, GitHub's advisory number,
# which it does when GitHub's advisory has no CVE alias: the CVE IDs the advisory's title and then its
# description name, each once, comma-separated. It's empty for any other finding. A CVE ID holds no tab
# or line break, so this field can't split a line either.

TRIVY_TEMPLATE = (
    "{{- range $r := . }}{{- range .Vulnerabilities }}"
    "{{ $r.Target }}\t{{ $r.Class }}\t{{ $r.Type }}\t{{ .VulnerabilityID }}\t{{ .PkgName }}\t"
    "{{ .PkgPath }}\t{{ .InstalledVersion }}\t{{ .FixedVersion }}\t{{ .Status }}\t{{ .Severity }}\t"
    '{{ .Title | replace "\\t" " " | replace "\\n" " " | replace "\\r" " " }}\t'
    '{{ if hasPrefix "GHSA-" .VulnerabilityID }}'
    '{{ regexFindAll "CVE-[0-9]{4}-[0-9]{4,}" (printf "%s %s" .Title .Description) -1 | uniq | join "," }}'
    "{{ end }}\n"
    "{{ end }}{{ end }}"
)
ROW_FIELDS = ("target", "class", "type", "id", "pkg", "path", "installed", "fixed", "status", "severity",
              "title", "named_cves")

# HOST_RE: a valid host name. Host names become file names in /data/inventories, so only letters,
# digits, '.', '_' and '-' are allowed, starting with a letter or digit, at most 63 characters.
# MAX_PACKAGES caps the size of one dpkg inventory.

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
MAX_PACKAGES = 50000

# --------------------------------------------------------------------------- package inventories

class InventoryError(ValueError):

    """The submitted inventory can't be used; the message is safe to show to the sender."""

# The characters dpkg allows in package names, versions and architectures, and the form of a Source
# field: a source package name, followed by its version in parentheses when it differs from the
# binary package's.

_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*$")
_VER_RE = re.compile(r"^[A-Za-z0-9.+~:-]+$")
_ARCH_RE = re.compile(r"^[a-z0-9-]+$")
_SRC_RE = re.compile(r"^([a-z0-9][a-z0-9+.-]*)(?: \(([A-Za-z0-9.+~:-]+)\))?$")

def parse_dpkg_inventory(text: str) -> tuple[dict, list[dict]]:

    """Parse the dpkg inventory format sent by send-inventory.sh:

        os_id=ubuntu
        os_version=22.04
        ---
        <Package>\t<Version>\t<Architecture>\t<Source>\t<Status>     (dpkg-query -W -f=...)

    Returns (header fields, packages), each package being {name, version, arch, src_name, src_version}.
    Raises InventoryError, with a message meant for the sender, when the list can't be used.
    """

    head, sep, body = text.replace("\r\n", "\n").partition("\n---\n")
    if not sep:
        raise InventoryError("missing '---' line between the header and the package list")

    # Header lines are key=value; lines starting with '#' are comments.

    meta: dict[str, str] = {}
    for line in head.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            meta[k.strip()] = v.strip().strip('"')

    # The list becomes a Debian-style SBOM, so only Debian and Ubuntu are accepted; Raspbian (Raspberry
    # Pi OS) is checked with Debian's security data. Other systems send an SBOM instead.

    os_id = meta.get("os_id", "").lower()
    if os_id == "raspbian":
        os_id = "debian"
    if os_id not in ("debian", "ubuntu"):
        raise InventoryError(f"unsupported os_id {os_id!r}; send a CycloneDX SBOM instead")

    os_version = meta.get("os_version", "")
    if not re.fullmatch(r"[0-9][0-9.]{0,9}", os_version):
        raise InventoryError("os_version is missing or invalid")
    meta["os_id"], meta["os_version"] = os_id, os_version

    # Package lines. Names, versions and architectures must use only the characters dpkg allows, since
    # they end up in package URLs. An empty Source field means the source package is named like the binary one.
    # Each (name, architecture) is kept once.

    pkgs, seen = [], set()
    for n, line in enumerate(body.splitlines(), 1):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 5:
            raise InventoryError(f"package line {n}: expected 5 tab-separated fields")
        name, version, arch, source, status = (p.strip() for p in parts[:5])

        # Only packages whose status ends in "installed" count; this skips removed packages that only
        # left config files, half-installed ones, etc.

        if status.split()[-1:] != ["installed"]:
            continue
        if not (_PKG_RE.match(name) and _VER_RE.match(version) and _ARCH_RE.match(arch)):
            raise InventoryError(f"package line {n}: invalid name, version or architecture")

        src_name, src_version = name, version
        if source:
            m = _SRC_RE.match(source)
            if not m:
                raise InventoryError(f"package line {n}: invalid Source field")
            src_name, src_version = m.group(1), m.group(2) or version

        if (name, arch) in seen:
            continue
        seen.add((name, arch))
        pkgs.append({"name": name, "version": version, "arch": arch,
                     "src_name": src_name, "src_version": src_version})
        if len(pkgs) > MAX_PACKAGES:
            raise InventoryError(f"more than {MAX_PACKAGES} packages")

    if not pkgs:
        raise InventoryError("no installed packages in the list")
    return meta, pkgs

def parse_os_release(text: str) -> dict:

    """Parse /etc/os-release text into {KEY: value}, with surrounding quotes removed."""

    out = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out

def split_deb_version(v: str) -> tuple[str, str, str]:

    """'1:2.37.2-4ubuntu3.6' -> ('1', '2.37.2', '4ubuntu3.6')

    A Debian version split into (epoch, upstream version, Debian revision); a missing epoch or
    revision is ''. The revision is everything after the last '-'."""

    epoch, rest = v.split(":", 1) if ":" in v else ("", v)
    upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
    return epoch, upstream, revision

def cyclonedx(root_name: str, components: list[dict], dependencies: list[dict], root_ref: str) -> dict:

    """A CycloneDX 1.6 document whose root is an application component named root_name (bom-ref
    root_ref), with the given components and dependency list."""

    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": core.now_iso(),
                     "component": {"bom-ref": root_ref, "type": "application", "name": root_name}},
        "components": components, "dependencies": dependencies,
    }

def dpkg_inventory_to_cyclonedx(host: str, meta: dict, pkgs: list[dict]) -> dict:

    """Build a CycloneDX SBOM shaped like Trivy's own output, so Trivy applies the
    distro's security tracker (with backported fixes) exactly as in a filesystem scan."""

    os_id, os_version = meta["os_id"], meta["os_version"]
    q = urllib.parse.quote

    # The operating-system component tells Trivy which distribution release's security data applies.

    os_ref, root_ref = str(uuid.uuid4()), str(uuid.uuid4())
    components = [{
        "bom-ref": os_ref, "type": "operating-system", "name": os_id, "version": os_version,
        "properties": [{"name": "aquasecurity:trivy:Class", "value": "os-pkgs"},
                       {"name": "aquasecurity:trivy:Type", "value": os_id}],
    }]

    # One library component per package. Its package URL carries the version without the epoch (the
    # epoch goes in a qualifier, as in Trivy's output). The aquasecurity:trivy:* properties give the
    # source package's name and version, because Debian and Ubuntu key their security notices on the
    # source package (openssl, not libssl3); without them most findings would be missed.

    refs = []
    for p in pkgs:
        epoch, upstream, revision = split_deb_version(p["version"])
        purl_version = upstream + (f"-{revision}" if revision else "")
        quals = f"arch={q(p['arch'])}&distro={os_id}-{os_version}" + (f"&epoch={epoch}" if epoch else "")
        purl = f"pkg:deb/{os_id}/{q(p['name'], safe='')}@{q(purl_version, safe='')}?{quals}"

        s_epoch, s_upstream, s_revision = split_deb_version(p["src_version"])
        props = [
            {"name": "aquasecurity:trivy:PkgID", "value": f"{p['name']}@{p['version']}"},
            {"name": "aquasecurity:trivy:PkgType", "value": os_id},
            {"name": "aquasecurity:trivy:SrcName", "value": p["src_name"]},
            {"name": "aquasecurity:trivy:SrcVersion", "value": s_upstream},
        ]
        if s_revision:
            props.append({"name": "aquasecurity:trivy:SrcRelease", "value": s_revision})
        if s_epoch:
            props.append({"name": "aquasecurity:trivy:SrcEpoch", "value": s_epoch})

        components.append({"bom-ref": purl, "type": "library", "name": p["name"],
                           "version": p["version"], "purl": purl, "properties": props})
        refs.append(purl)

    # The dependency graph mirrors Trivy's own: the root depends on the operating system, which
    # depends on every package.

    deps = ([{"ref": root_ref, "dependsOn": [os_ref]}, {"ref": os_ref, "dependsOn": refs}]
            + [{"ref": r, "dependsOn": []} for r in refs])
    return cyclonedx(host, components, deps, root_ref)

def validate_sbom(raw: bytes) -> dict:

    """Parse a submitted SBOM. Only a JSON object that is a CycloneDX document (bomFormat) or an SPDX
    document (spdxVersion) is accepted; anything else raises InventoryError for the sender."""

    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as e:
        raise InventoryError(f"SBOM is not valid JSON: {e}") from None
    if not isinstance(doc, dict) or not (doc.get("bomFormat") == "CycloneDX" or "spdxVersion" in doc):
        raise InventoryError("JSON body must be a CycloneDX or SPDX SBOM")
    return doc

def detect_kind(raw: bytes) -> str:

    """'sbom' for a body that starts with '{' (JSON), otherwise 'dpkg' (the dpkg inventory format)."""

    return "sbom" if raw.lstrip()[:1] == b"{" else "dpkg"

def load_inventory(host: str, raw: bytes, kind: str) -> tuple[dict, dict]:

    """kind is 'dpkg' or 'sbom'. Returns (sbom_doc, info) where info describes the inventory.

    An SBOM is passed to Trivy as submitted; a dpkg inventory is parsed and converted to CycloneDX.
    info holds the format, the number of packages and, for dpkg inventories, the OS ('ubuntu 22.04').
    """

    if kind == "sbom":
        doc = validate_sbom(raw)
        return doc, {"format": "sbom", "packages": len(doc.get("components") or doc.get("packages") or [])}

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise InventoryError("package list is not UTF-8 text") from None
    meta, pkgs = parse_dpkg_inventory(text)
    return (dpkg_inventory_to_cyclonedx(host, meta, pkgs),
            {"format": "dpkg", "os": f"{meta['os_id']} {meta['os_version']}", "packages": len(pkgs)})

# --------------------------------------------------------------------------- Trivy

def parse_trivy_rows(text: str) -> list[dict]:

    """Parse TRIVY_TEMPLATE output into findings (dicts keyed by ROW_FIELDS). Lines that don't have
    exactly one field per ROW_FIELDS entry, or have no vulnerability ID, are ignored."""

    rows = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == len(ROW_FIELDS) and parts[3]:
            rows.append(dict(zip(ROW_FIELDS, (p.strip() for p in parts))))
    return rows

def scan_sbom(doc: dict, timeout: int = 900) -> list[dict]:

    """Scan an SBOM with the Trivy client against the Trivy server (TRIVY_SERVER / TRIVY_TOKEN).

    Unfixed vulnerabilities are included (TRIVY_IGNORE_UNFIXED=false), because exploited CVEs without
    a fix are reported too, and only the vulnerability scanner runs. Raises RuntimeError with the end
    of Trivy's error output when it fails, or subprocess.TimeoutExpired after `timeout` seconds."""

    env = dict(os.environ, TRIVY_IGNORE_UNFIXED="false", TRIVY_SCANNERS="vuln")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sbom.cdx.json"
        path.write_text(json.dumps(doc))
        r = subprocess.run(["trivy", "sbom", str(path), "--quiet", "--format", "template",
                            "--template", TRIVY_TEMPLATE],
                           capture_output=True, text=True, timeout=timeout, env=env)

    if r.returncode != 0:
        raise RuntimeError("Trivy failed: " + (r.stderr.strip()[-500:] or f"exit code {r.returncode}"))
    return parse_trivy_rows(r.stdout)

def scan_rootfs(root: Path, distro: str, timeout: int = 900) -> tuple[list[dict], int]:

    """Scan the OS packages of a directory that holds a system's package database at its usual path
    (dpkg, rpm or apk) with the Trivy client against the Trivy server, as the given distribution and
    release ('ubuntu/22.04'). Returns (findings, number of OS packages Trivy found).

    Trivy is told the distribution (--distro) because it doesn't recognise some, such as Debian,
    Ubuntu and Amazon Linux, from their os-release alone. As in scan_sbom, unfixed vulnerabilities are
    included, only the vulnerability scanner runs, and a failure raises RuntimeError or
    subprocess.TimeoutExpired. The template is TRIVY_TEMPLATE preceded by a '#packages<TAB>N' line per
    scan target, N being the packages --list-all-pkgs makes Trivy list; parse_trivy_rows skips those
    lines, because they don't have one field per ROW_FIELDS entry."""

    env = dict(os.environ, TRIVY_IGNORE_UNFIXED="false", TRIVY_SCANNERS="vuln")
    r = subprocess.run(["trivy", "rootfs", str(root), "--distro", distro, "--pkg-types", "os", "--list-all-pkgs",
                        "--quiet", "--format", "template",
                        "--template", "{{- range . }}#packages\t{{ len .Packages }}\n{{ end }}" + TRIVY_TEMPLATE],
                       capture_output=True, text=True, timeout=timeout, env=env)

    if r.returncode != 0:
        raise RuntimeError("Trivy failed: " + (r.stderr.strip()[-500:] or f"exit code {r.returncode}"))
    packages = sum(int(line.split("\t")[1]) for line in r.stdout.splitlines() if line.startswith("#packages\t"))
    return parse_trivy_rows(r.stdout), packages

# Java archives, which Trivy can only name with its Java database (a download of about 1 GB): with
# SCAN_CONTAINER_JAVA off, scan_image has Trivy skip them, so it never downloads the database.

JAVA_ARCHIVES = ("**/*.jar", "**/*.war", "**/*.ear", "**/*.par")

def java_on() -> bool:

    """Whether SCAN_CONTAINER_JAVA is on ('1', 'true', 'yes' or 'on')."""

    return os.environ.get("SCAN_CONTAINER_JAVA", "").strip().lower() in ("1", "true", "yes", "on")

def scan_image(image_id: str, timeout: int = 900) -> list[dict]:

    """Scan an image of the Docker daemon on this host, by its ID, with the Trivy client against the Trivy
    server: its OS and language packages, read through the Docker proxy's socket file (containers.SOCKET).
    As in scan_sbom, unfixed vulnerabilities are included, only the vulnerability scanner runs, and a
    failure raises RuntimeError or subprocess.TimeoutExpired.

    Trivy writes the image it exports (when the Trivy server lacks some of its layers), up to the image's
    size, to a temporary file in TMPDIR, which is <DATA_DIR>/cache/trivy-tmp, on disk: the scheduler's /tmp
    is in memory. That folder is emptied before each scan, because a scan killed at its time limit, or in a
    container stopped meanwhile, leaves its file behind. must_fix.py's lock keeps two scans from sharing it.

    Its cache folder is <DATA_DIR>/cache/trivy/<its version>, and the other versions' folders are deleted,
    so that an upgraded Trivy downloads its own Java database rather than failing on an old one it can't
    read. With SCAN_CONTAINER_JAVA off (java_on), it skips Java archives (JAVA_ARCHIVES) and so never needs
    the database. On, it's told not to update the database (--skip-java-db-update) while the copy in the
    cache folder was downloaded less than JAVA_DB_REFRESH_DAYS days ago (default 90); otherwise Trivy
    downloads a new one if its own rule says the copy is out of date, when it next reads the database:
    only while analysing a layer the Trivy server hasn't analysed before, a new or changed image's, since
    it reuses the server's stored analysis of the others. The settings are read at each call."""

    data = Path(os.environ.get("DATA_DIR", "/data")) / "cache"
    tmp, caches = data / "trivy-tmp", data / "trivy"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)

    out = subprocess.run(["trivy", "--version"], capture_output=True, text=True, timeout=60).stdout
    cache = caches / re.search(r"Version: (\S+)", out).group(1)
    cache.mkdir(parents=True, exist_ok=True)
    for other in caches.iterdir():
        if other != cache:
            shutil.rmtree(other, ignore_errors=True)

    args = ["trivy", "image", image_id, "--image-src", "docker", "--docker-host", f"unix://{containers.SOCKET}",
            "--cache-dir", str(cache), "--quiet", "--format", "template", "--template", TRIVY_TEMPLATE]
    if not java_on():
        args += [a for pattern in JAVA_ARCHIVES for a in ("--skip-files", pattern)]
    elif _java_db_age_days(cache) < float(os.environ.get("JAVA_DB_REFRESH_DAYS") or 90):
        args.append("--skip-java-db-update")

    env = dict(os.environ, TRIVY_IGNORE_UNFIXED="false", TRIVY_SCANNERS="vuln", TMPDIR=str(tmp))
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env)
    if r.returncode != 0:
        raise RuntimeError("Trivy failed: " + (r.stderr.strip()[-500:] or f"exit code {r.returncode}"))
    return parse_trivy_rows(r.stdout)

def _java_db_age_days(cache: Path) -> float:

    """Days since Trivy downloaded the copy of its Java database in this cache folder (DownloadedAt in its
    java-db/metadata.json, a Go time, whose fraction of a second is cut to the microseconds Python reads,
    and its Z read as UTC);
    infinite without a copy that says."""

    try:
        stamp = json.loads((cache / "java-db" / "metadata.json").read_text())["DownloadedAt"]
        at = dt.datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", stamp).replace("Z", "+00:00"))
    except (OSError, ValueError, KeyError, TypeError):
        return math.inf
    return (dt.datetime.now(dt.timezone.utc) - at).total_seconds() / 86400
