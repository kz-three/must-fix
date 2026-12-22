# Software list

List software here that isn't installed by the package manager, then set `SOFTWARE_LIST_PATH` in `.env` to this
file. must-fix reads every Markdown table that has **Software** and **Version** columns and ignores
everything else, so you can keep notes in the same file.

**Software names are looked up in NVD's product dictionary** (a free-text search, like `apt search`).
Every plausible product is checked, and the report shows which ones each CVE came from. Write names
the way the vendor does ("Atlassian Confluence", "Apache HTTP Server"). Names that can't be placed,
e.g. "FortiGate" (whose NVD product is FortiOS), get a proposed product in Claude's nightly action plan
(if a Claude credential is configured), which you save from Claude Code with must-fix's
`remember_product`; mappings are kept in `data/maps/name-map.json`, which you can also edit.

The optional **Match** column says exactly how to look an entry up:

| Match | Meaning |
|---|---|
| empty | Find it by name (above) |
| `npm`, `pypi`, `maven`, `golang`, `cargo`, `gem`, `nuget`, `composer`, … | A package from that ecosystem; Software is the package name (Maven: `group:artifact`). Matched precisely by Trivy |
| `pkg:…` | A full [package URL](https://github.com/package-url/purl-spec); the version is added if missing |
| `cpe:2.3:<part>:<vendor>:<product>` | An exact NVD product ID |

| Software | Version | Match |
|---|---|---|
| Atlassian Confluence | 7.13.0 | |
| Grafana | 8.3.0 | |
| requests | 2.31.0 | pypi |
| org.apache.logging.log4j:log4j-core | 2.14.1 | maven |
| Office printer firmware | 3.2 | cpe:2.3:o:examplevendor:printer_firmware |
