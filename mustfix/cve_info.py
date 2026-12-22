"""How serious given CVEs are (cve_details, the answer of the MCP tool of that name): NVD's record, the
KEV list's details, CISA's assessment, EPSS, VulnCheck's paid evidence when it's on and the ready-made attack
tools when it's off, and which machines in the nightly report have each CVE.

Python 3.10+ standard library only.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import exploitation
import reporting
import vulncheck

# For cve_details: the CVSS vector's metrics in words (version 4.0's impact on the vulnerable system is
# VC, VI and VA; 3.x's is C, I and A), exploit maturity as reports spell it, NVD's placeholder weakness
# IDs that say nothing, the reference tags that lead to a fix, and the most CVEs per call.

_AV = {"N": "over the network", "A": "from the adjacent network", "L": "with local access", "P": "with physical access"}
_AC = {"L": "low complexity", "H": "high complexity"}
_PR = {"N": "no privileges", "L": "low privileges", "H": "high privileges"}
_UI = {"N": "no user interaction", "R": "a user's interaction", "P": "a user's passive interaction",
       "A": "a user's active interaction"}
_IMPACT = {"H": "high", "L": "low", "N": "none"}
_MATURITY = {"weaponized": "weaponised", "poc": "proof of concept"}
_PLACEHOLDER_CWES = {"NVD-CWE-noinfo", "NVD-CWE-Other"}
_FIX_TAGS = ("Vendor Advisory", "Patch", "Mitigation")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
MAX_CVE_DETAILS = 20

# The nightly report's JSON (must_fix.py writes it; the MCP server has it read-only), and the names
# cve_details gives its lists.

LATEST_REPORT = Path(os.environ.get("DATA_DIR", "/data")) / "reports" / "latest.json"
_LIST_NAMES = {"must_fix": "must fix", "exploited_no_fix": "exploited, no fix yet",
               "likely_exploited": "likely to be exploited", "critical_not_exploited": "critical with a fix",
               "others": "other CVEs found"}

def cve_details(cves: list[str], kev: dict, token: str, machines: bool = True) -> str:

    """How serious each CVE is, as Markdown, so that a user can judge what not patching risks: at a
    glance; which machines in the nightly report have it (only with `machines`, which the MCP server
    turns off for users who aren't admins); what it is and how it's attacked;
    exploitation in the wild; the exploits; and advisory and patch links (see _cve_section). With VULNCHECK_PAID on, exploitation and exploits come from
    VulnCheck's exploit intelligence and its ransomware, botnet and threat-actor lists; otherwise from
    the KEV list and Metasploit's and Nuclei's lists (exploitation.attack_tools), which then name the
    ready-made attack tools for any CVE. kev is exploitation.load_kev's list, which must be current
    (exploitation.kev_details reads the same load)."""

    paid = vulncheck.paid_on()
    tools = None if paid else exploitation.attack_tools()
    epss, epss_date = exploitation.epss_scores(set(cves))
    report = None
    if machines:
        try:
            report = json.loads(LATEST_REPORT.read_text())
        except (OSError, ValueError):
            pass
    lines = ["# CVE details", "",
             "Sources: VulnCheck KEV, NVD's records (through VulnCheck), CISA's assessment (SSVC), FIRST's EPSS"
             + (f" (scores of {epss_date})" if epss_date else "") + (", VulnCheck's exploit intelligence" if paid else "")
             + (", Metasploit's modules and Nuclei's templates" if tools is not None else "") + ".", ""]
    for cve in cves:
        lines += _cve_section(cve, kev, epss, paid, token, report, machines, tools)
    return "\n".join(lines)

def _cve_section(cve: str, kev: dict, epss: dict, paid: bool, token: str, report: dict | None,
                 machines: bool, tools: dict | None) -> list[str]:

    """One CVE's section of cve_details, as Markdown lines; the 'Your machines' lines only with
    `machines`; the ready-made attack tools only with `tools`, exploitation.attack_tools' answer."""

    if not CVE_RE.match(cve):
        return [f"## {cve}", "", "Not a CVE ID (CVE-YYYY-NNNN).", ""]
    k, d = kev.get(cve), exploitation.kev_details().get(cve, {})

    # Its NVD record, and with VULNCHECK_PAID on its record in VulnCheck's exploit intelligence. If that
    # can't be reached, this CVE gets the free data and says why.

    note = ""
    try:
        rec = (vulncheck.nvd_get("cves/2.0", {"cveId": cve}, token).get("vulnerabilities") or [{}])[0].get("cve") or {}
    except Exception as e:
        rec, note = {}, f"NVD's record couldn't be fetched ({vulncheck.failure(e)}). "
    x = {}
    if paid:
        try:
            x = (vulncheck.vulncheck_get("/v3/index/exploits", {"cve": cve}, token).get("data") or [{}])[0]
        except Exception as e:
            if rec or k:
                note += f"VulnCheck's exploit intelligence couldn't be reached ({vulncheck.failure(e)}), so this uses the free data. "
    if not (rec or k or x):
        return [f"## {cve}", "", note + "Not found: NVD has no record of it and it isn't on VulnCheck KEV.", ""]

    m, t = rec.get("metrics") or {}, x.get("timeline") or {}
    ssvc = {key: val for s in m.get("ssvcV203") or [] for o in (s.get("ssvcData") or {}).get("options") or []
            for key, val in o.items()}
    desc = next((x_["value"] for x_ in rec.get("descriptions") or [] if x_.get("lang") == "en"), "")
    lines = [f"## {cve}" + (f": {k['name']}" if k else ""), ""] + ([f"> {note.strip()}", ""] if note else [])

    # At a glance: whether it's exploited, how weaponised (with the free data, its public exploits and the
    # ready-made attack tools), what CISA says an attacker can do, EPSS. mine holds this CVE's modules and
    # templates, by list.

    mine = (tools or {}).get(cve, {})
    glance = ["exploited in the wild: " + ("yes (VulnCheck KEV)" if k else "not known")]
    if x:
        glance.append("weaponised exploit: " + (("yes, commercial" if x.get("commercial_exploit_found") else "yes")
                                                if x.get("weaponized_exploit_found") else
                                                "proof of concept only" if x.get("public_exploit_found") else "none known"))
    elif k:
        glance.append(f"public exploits: {k['public_exploits'] or 'none known'}")
    if tools is not None:
        names = [name for key, name in exploitation.TOOL_NAMES if mine.get(key)]
        glance.append(f"ready-made attack tool: {', '.join(names) or 'none known'}")
    if ssvc:
        glance += [f"attacks can be automated: {ssvc.get('automatable', '?')}",
                   f"technical impact: {ssvc.get('technicalImpact', '?')}"]
    if cve in epss:
        glance.append(f"EPSS {reporting.epss_percent({'epss': epss[cve][0]})} (percentile {epss[cve][1] * 100:.0f})")
    lines += ["**At a glance:** " + "; ".join(glance) + ".", ""] + (_your_machines(cve, k, report) if machines else [])

    # What it is and how it's attacked: NVD's description in full and the KEV list's where it differs,
    # the CVSS vector in words, CISA's assessment and the weaknesses.

    lines += ["### What it is and how it's attacked", ""]
    if desc:
        lines += [desc, ""]
    if d.get("description") and d["description"] != desc:
        lines += [f"KEV: {d['description']}", ""]
    weak = sorted(({w["value"] for x_ in rec.get("weaknesses") or [] for w in x_.get("description") or []}
                   | set(d.get("cwes") or [])) - _PLACEHOLDER_CWES)
    lines += ["- " + (_cvss_words(m) or "No CVSS score yet"),
              (f"- CISA's assessment ({(m['ssvcV203'][0].get('ssvcData') or {}).get('timestamp', '')[:10]}): "
               f"exploitation {ssvc.get('exploitation', '?')}, automatable {ssvc.get('automatable', '?')}, "
               f"technical impact {ssvc.get('technicalImpact', '?')}") if ssvc else "- No assessment by CISA",
              f"- Weakness: {', '.join(weak) if weak else 'not given'}", ""]

    # Exploitation in the wild: the KEV list's dates and exploitation reports, then with paid data the
    # ransomware families, botnets and threat actors, each with when it was first and last reported, and
    # whether VulnCheck's canaries or honeypots saw attacks. A name list that can't be reached leaves
    # the names out.

    lines += ["### Exploitation in the wild", ""]
    if k:
        lines.append(f"- On VulnCheck KEV since {k['date_added']}" +
                     (f"; on CISA's KEV since {d['cisa_date_added']} (CISA's patch deadline {d['cisa_due']})"
                      if d.get("cisa_date_added") else "; not on CISA's KEV"))
        if d.get("first_report"):
            lines.append(f"- {k['exploitation_reports']} exploitation reports, first {d['first_report']}, "
                         f"latest {d['latest_report']}")
    else:
        lines.append("- Not on VulnCheck KEV: no known exploitation")
    if x:
        n, unknown = x.get("counts") or {}, []
        for label, index, kind, count in (("Ransomware", "ransomware", "ransomware", "ransomware_families"),
                                          ("Botnets", "botnets", "botnet", "botnets"),
                                          ("Threat actors", "threat-actors", "threat_actor", "threat_actors")):
            try:
                names = exploitation.exploiter_names(index, token).get(cve, [])
            except Exception:
                names = []
            if not (names or n.get(count)):
                unknown.append(label.lower())
                continue
            span = (f" (first {t.get('first_reported_' + kind, '')[:10]}, latest {t.get('most_recent_reported_' + kind, '')[:10]})"
                    if t.get("first_reported_" + kind) else "")
            lines.append(f"- {label}: " + (", ".join(names[:8]) + (f" and {len(names) - 8} more" if len(names) > 8 else "")
                                           if names else str(n[count])) + span)
        if unknown:
            lines.append("- No " + (" or ".join(unknown) if len(unknown) < 3 else f"{unknown[0]}, {unknown[1]} or {unknown[2]}")
                         + " known")
        seen = [who for who, flag in (("VulnCheck's canaries", "reported_exploited_by_vulncheck_canaries"),
                                      ("honeypots", "reported_exploited_by_honeypot_service")) if x.get(flag)]
        lines.append("- Attacks seen by " + " and ".join(seen) if seen else "- Not seen by VulnCheck's canaries or honeypots")
    elif k:
        lines.append(f"- Ransomware: {'yes' if k['ransomware'] else 'not known'}; "
                     f"seen by VulnCheck's canaries: {'yes' if k['canaries'] else 'no'}")
    lines.append("")

    # The exploits. With paid data: how many, the most mature, whether one is commercial, their kinds,
    # when the first, first weaponised and latest appeared, and the five most dangerous (weaponised
    # first, earliest first) by name. Otherwise the KEV list's public exploits, and the Metasploit modules
    # and Nuclei templates by name, at most five of each.

    lines += ["### Exploits", ""]
    ex = x.get("exploits") or []
    if ex:
        kinds = sorted({{"infoleak": "info leak"}.get(e["exploit_type"], e["exploit_type"].replace("-", " "))
                        for e in ex if e.get("exploit_type")})
        lines.append(f"- {len(ex)} exploit{'s' if len(ex) > 1 else ''}, the most mature {_MATURITY.get(x.get('max_exploit_maturity'), 'unknown')}"
                     + (", one commercial" if x.get("commercial_exploit_found") else "")
                     + (f"; kinds: {', '.join(kinds)}" if kinds else ""))
        lines.append(f"- First published {t.get('first_exploit_published', '?')[:10]}"
                     + (f", first weaponised {t['first_exploit_published_weaponized_or_higher'][:10]}"
                        if t.get("first_exploit_published_weaponized_or_higher") else "")
                     + f", latest {t.get('most_recent_exploit_published', '?')[:10]}")
        top = sorted(ex, key=lambda e: (e.get("exploit_maturity") != "weaponized", e.get("date_added") or ""))[:5]
        lines += [f"  - {reporting.cell(e.get('name', ''))[:120]} ({_MATURITY.get(e.get('exploit_maturity'), '?')}, "
                  f"{e.get('refsource', '?')}, {(e.get('date_added') or '')[:10]})" for e in top]
    elif k and k["public_exploits"]:
        lines.append(f"- {k['public_exploits']} public exploit{'s' if k['public_exploits'] > 1 else ''}"
                     + (f"; kinds: {', '.join(k['exploit_types'])}" if k["exploit_types"] else "")
                     + (f"; first {d['first_public_exploit']}" if d.get("first_public_exploit") else ""))
    elif not mine:
        lines.append("- No public exploits known")
    for key, name in exploitation.TOOL_NAMES:
        found = mine.get(key) or []
        if found:
            kind = "module" if key == "metasploit" else "template"
            lines.append(f"- {name} {kind}{'s' if len(found) > 1 else ''}: {', '.join(found[:5])}"
                         + (f" and {len(found) - 5} more" if len(found) > 5 else ""))
    lines.append("")

    # Up to five links that lead to a fix: vendor advisories, patches, mitigations.

    refs = [r for r in rec.get("references") or [] if set(r.get("tags") or []) & set(_FIX_TAGS)][:5]
    if refs:
        lines += ["### Advisories and patches", ""]
        lines += [f"- {r['url']} ({', '.join(tag for tag in r['tags'] if tag in _FIX_TAGS)})" for r in refs] + [""]
    return lines

def _your_machines(cve: str, k: dict | None, report: dict | None) -> list[str]:

    """The 'Your machines' lines of cve_details: for each host in the nightly report, the software that
    has the CVE (named short, as the report's table of every CVE does), with its installed and fixed
    versions, the report's list it's in, and whether the report flags it as a likely false positive.
    Software checked under a guessed name (the report's uncertain list) is an uncertain identification:
    it's named as written, with what it was taken as, and the host is neither affected nor not affected.

    The report keeps only the CVEs it lists (exploited, likely to be exploited, critical with a fix);
    the rest are only counted. So a host without the CVE is 'not affected' only when the CVE was on the
    KEV list when the report ran; a CVE added since may affect a host the report didn't list it for,
    and one that isn't exploited may be among the counted ones. A host with an advisory Trivy names by
    a GHSA number whose text names the CVE (the report's named_exploited) is neither affected nor not
    affected: it's named with that advisory, for the reader to check whether it's the same flaw."""

    lines = ["### Your machines", ""]
    if not report or not report.get("hosts"):
        return lines + ["No nightly report yet.", ""]
    when = report.get("generated_at", "")[:16].replace("T", " ")
    lines.append(f"From the nightly report of {when} UTC:")
    for h in report["hosts"]:
        found = [(name, g, c) for key, name in _LIST_NAMES.items() for g in h.get(key) or []
                 for c in g["cves"] if c["id"] == cve]
        unsure = [(g, c) for g in h.get("uncertain") or [] for c in g["cves"] if c["id"] == cve]
        named = [(g, c) for g in h.get("named_exploited") or [] for c in g["cves"] if cve in c["names"]]
        if found or unsure or named:
            lines += [f"- {h['host']}: {reporting.group_short_name(g)} {g['installed']}, "
                      + (f"fixed in {c['fixed'] or g['fixed']}" if c["fixed"] or g["fixed"] else "no fixed version")
                      + f" ({name})" + ("; likely a false positive: Ubuntu's Snap transition package"
                                        if g.get("note") == reporting.SNAP_NOTE else "") for name, g, c in found]
            lines += [f"- {h['host']}: uncertain identification: {g['packages'][0]} {g['installed']} taken as "
                      f"{g['guessed']} ({', '.join(p.split(':', 3)[3] for p in g['products'])})"
                      + (f"; if it is, fixed in {c['fixed'] or g['fixed']}" if c["fixed"] or g["fixed"] else "")
                      for g, c in unsure]
            lines += [f"- {h['host']}: {reporting.group_short_name(g)} {g['installed']} has {c['id']}, whose advisory "
                      "names this CVE; check whether it's the same flaw" for g, c in named]
        elif k and k["date_added"] <= report.get("generated_at", "")[:10]:
            lines.append(f"- {h['host']}: not affected")
        elif k:
            lines.append(f"- {h['host']}: not listed; the CVE joined the KEV list after this report, so the next "
                         "nightly run will tell")
        else:
            lines.append(f"- {h['host']}: not listed (the report lists only exploited, likely-to-be-exploited and "
                         "critical CVEs)")
    return lines + [""]

def _cvss_words(m: dict) -> str:

    """A CVE record's newest CVSS assessment (4.0, 3.1, 3.0) in words: score and severity, how it's
    attacked and its impact. A 2.0 assessment is given as its score and vector; '' without any."""

    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        if m.get(key):
            c = m[key][0].get("cvssData") or {}
            v = dict(p.split(":", 1) for p in c.get("vectorString", "").split("/")[1:] if ":" in p)
            impact = [_IMPACT.get(v.get(x) or v.get("V" + x), "?") for x in ("C", "I", "A")]
            return (f"CVSS {c.get('version')} {c.get('baseScore')} ({str(c.get('baseSeverity', '')).lower()}): "
                    f"{_AV.get(v.get('AV'), '?')}, {_AC.get(v.get('AC'), '?')}, {_PR.get(v.get('PR'), '?')}, "
                    f"{_UI.get(v.get('UI'), '?')}; impact on confidentiality {impact[0]}, integrity {impact[1]}, "
                    f"availability {impact[2]}")
    if m.get("cvssMetricV2"):
        c = m["cvssMetricV2"][0].get("cvssData") or {}
        return f"CVSS 2.0 {c.get('baseScore')}: {c.get('vectorString')}"
    return ""
