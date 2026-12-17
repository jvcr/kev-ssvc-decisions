# CISA KEV with SSVC decisions and EPSS

A daily machine-readable list of every entry in the CISA Known Exploited Vulnerabilities (KEV) catalog. Each entry has its KEV dates, the remediation decision computed by [Nolgard](https://nolgard.com), the inputs behind that decision with the source of each input, the FIRST EPSS score, and a link to the CVE page on Nolgard.

- [`data/kev.csv`](data/kev.csv): one row per KEV entry.
- [`data/kev.json`](data/kev.json): the same data as nested JSON, plus build metadata.

A GitHub Actions workflow rebuilds both files once a day and commits them when anything changed.

## Current snapshot

<!-- stats:start -->
Last build: 2026-12-17. KEV catalog 2026.12.16, 1850 entries.

| Decision | Entries |
|---|---|
| Fix now (`act`) | 731 |
| Fix this sprint (`attend`) | 1119 |

Latest KEV additions:

| CVE | Vendor | Product | Added to KEV | Decision | EPSS |
|---|---|---|---|---|---|
| [CVE-2022-0342](https://nolgard.com/cve/CVE-2022-0342) | Zyxel | Multiple Firewalls | 2026-12-16 | Fix now | 0.9487 |
| [CVE-2022-26771](https://nolgard.com/cve/CVE-2022-26771) | Apple | Multiple Products | 2026-12-16 | Fix this sprint | 0.0110 |
| [CVE-2022-32793](https://nolgard.com/cve/CVE-2022-32793) | Apple | Multiple Products | 2026-12-16 | Fix this sprint | 0.0119 |
| [CVE-2023-45648](https://nolgard.com/cve/CVE-2023-45648) | Apache | Tomcat | 2026-12-16 | Fix this sprint | 0.0588 |
| [CVE-2024-25608](https://nolgard.com/cve/CVE-2024-25608) | Liferay | Portal and DXP | 2026-12-16 | Fix this sprint | 0.0097 |
| [CVE-2024-3157](https://nolgard.com/cve/CVE-2024-3157) | Google | Chromium | 2026-12-16 | Fix this sprint | 0.0085 |
| [CVE-2024-37152](https://nolgard.com/cve/CVE-2024-37152) | Argo Project | Argo CD | 2026-12-16 | Fix this sprint | 0.0235 |
| [CVE-2024-38474](https://nolgard.com/cve/CVE-2024-38474) | Apache | HTTP Server | 2026-12-16 | Fix now | 0.0246 |
| [CVE-2025-29927](https://nolgard.com/cve/CVE-2025-29927) | Vercel | Next.js | 2026-12-16 | Fix now | 0.9922 |
| [CVE-2025-4123](https://nolgard.com/cve/CVE-2025-4123) | Grafana | Grafana | 2026-12-16 | Fix this sprint | 0.9740 |
| [CVE-2025-4388](https://nolgard.com/cve/CVE-2025-4388) | Liferay | Portal and DXP | 2026-12-16 | Fix this sprint | 0.0389 |
| [CVE-2025-4576](https://nolgard.com/cve/CVE-2025-4576) | Liferay | Portal and DXP | 2026-12-16 | Fix this sprint | 0.0065 |
| [CVE-2025-46337](https://nolgard.com/cve/CVE-2025-46337) | ADOdb | ADOdb | 2026-12-16 | Fix now | 0.0076 |
| [CVE-2025-54249](https://nolgard.com/cve/CVE-2025-54249) | Adobe | Experience Manager | 2026-12-16 | Fix this sprint | 0.0215 |
| [CVE-2026-120017](https://nolgard.com/cve/CVE-2026-120017) | SAP | NetWeaver AS ABAP and ABAP Platform | 2026-12-16 | Fix now | 0.0044 |
<!-- stats:end -->

## Fields

| CSV column | JSON path | Meaning | Source |
|---|---|---|---|
| `cve_id` | `cve_id` | CVE identifier | CISA KEV |
| `kev_vendor_project` | `kev.vendor_project` | Vendor as named in KEV | CISA KEV |
| `kev_product` | `kev.product` | Product as named in KEV | CISA KEV |
| `kev_vulnerability_name` | `kev.vulnerability_name` | KEV entry title | CISA KEV |
| `kev_date_added` | `kev.date_added` | Date the CVE was added to KEV | CISA KEV |
| `kev_due_date` | `kev.due_date` | Remediation due date for US federal agencies (BOD 22-01) | CISA KEV |
| `kev_known_ransomware_campaign_use` | `kev.known_ransomware_campaign_use` | `Known` or `Unknown` | CISA KEV |
| `decision` | `decision.value` | `act`, `attend`, `track_star` or `track` | Nolgard |
| `decision_label` | `decision.label` | Fix now, Fix this sprint, Next patch cycle, Routine | Nolgard |
| `ssvc_table_result` | `decision.ssvc_table_result` | Result of the CISA SSVC table before the Nolgard policy floor | Nolgard |
| `sla_days` | `decision.sla_days` | Suggested fix window in days: 3, 14, 30 or 90 | Nolgard |
| `policy_floor` | `decision.policy_floor` | Empty, `active_exploitation` or `ransomware_network` (see below) | Nolgard |
| `exploitation` | `decision.inputs.exploitation.value` | `active`, `poc` or `none` | Nolgard, from the named source |
| `exploitation_source` | `decision.inputs.exploitation.source` | Where the exploitation value came from | Nolgard |
| `automatable` | `decision.inputs.automatable.value` | `yes` or `no` | Nolgard, from the named source |
| `automatable_source` | `decision.inputs.automatable.source` | `CISA SSVC`, `CVSS vector` or `assumed (no CVSS vector)` | Nolgard |
| `technical_impact` | `decision.inputs.technical_impact.value` | `total` or `partial` | Nolgard, from the named source |
| `technical_impact_source` | `decision.inputs.technical_impact.source` | `CISA SSVC`, `CVSS vector` or `assumed (no CVSS vector)` | Nolgard |
| `mission` | `decision.inputs.mission` | Always `medium` in this file (no asset context) | Nolgard |
| `epss` | `epss.score` | Probability of exploitation activity in the next 30 days, 0 to 1 | FIRST EPSS |
| `epss_percentile` | `epss.percentile` | Share of scored CVEs with the same or a lower score | FIRST EPSS |
| `epss_date` | `epss.date` | Date of the EPSS score | FIRST EPSS |
| `decision_model_version` | `decision.model_version` | Version of Nolgard's decision rules | Nolgard |
| `vektor_url` | `vektor_url` | CVE page on Nolgard with the full explanation (field name kept from the service's former name, Vektor) | Nolgard |

Rows are sorted by `kev_date_added`, newest first, then by CVE id. Decision and EPSS columns are empty when Nolgard has no record for a CVE yet; `kev.json` lists those ids in `without_vektor_record`.

## How the decision is computed

The decision follows the CISA SSVC coordinator decision tree (SSVC guide, Table 9) with one Nolgard policy overlay. The full rules are on the [methodology page](https://nolgard.com/methodology).

Inputs, each taken from the strongest available source:

- **Exploitation.** A KEV entry is `active` by definition, so every row here has exploitation `active` from `CISA KEV`.
- **Automatable.** CISA's own SSVC value from the CVE record (CISA Vulnrichment) when present. Otherwise derived from the CVSS vector: `yes` when the vector has network attack vector, no privileges required and no user interaction (`AV:N`, `PR:N`, `UI:N`). Without a vector it is assumed `no`.
- **Technical impact.** CISA's SSVC value when present. Otherwise `total` when the CVSS vector has high confidentiality and high integrity impact (`C:H` and `I:H`, or `VC:H` and `VI:H` for CVSS 4.0). Without a vector it is assumed `partial`.
- **Mission prevalence.** Set to `medium` for everyone. On Nolgard, a watchlist marked as internet-facing or critical uses `high`, which can raise the decision.

The table result is then adjusted by Nolgard policy:

- Active exploitation lifts the decision to at least `attend` (Fix this sprint). This is `policy_floor = active_exploitation`.
- A KEV entry with `Known` ransomware use on a network-reachable flaw (`AV:N`) is lifted to `act` (Fix now). This is `policy_floor = ransomware_network`.

`ssvc_table_result` shows the unadjusted SSVC table result, so the effect of the floor is visible. The fix windows follow NIST SP 800-40r4 emergency versus routine maintenance. The KEV due date is a federal deadline and is published separately.

The CVSS vectors used to derive `automatable` and `technical_impact` are not included in this file; only the derived value and the name of its source are. The CVE page on Nolgard shows the vector and its origin.

## Sources and licences

| Data | Source | Terms |
|---|---|---|
| KEV fields | [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CC0 1.0 (public domain) |
| CISA SSVC values used as inputs | [CISA Vulnrichment](https://github.com/cisagov/vulnrichment) | CC0 1.0 |
| EPSS score, percentile, date | [FIRST EPSS](https://www.first.org/epss/) | Free to use; FIRST requests attribution |
| Decision, inputs, source names, links | [Nolgard](https://nolgard.com) | CC0 1.0 |

See [ATTRIBUTION.md](ATTRIBUTION.md) and [LICENSE](LICENSE). This project is not affiliated with or endorsed by CISA, DHS or FIRST.

## Rebuilding locally

```sh
node scripts/build.mjs
```

Node 20 or newer, no dependencies, no credentials. The script downloads the KEV catalog from CISA and asks Nolgard's public [`POST /api/triage`](https://nolgard.com/api) endpoint for the decision and EPSS data, 500 CVE ids per request.

## Related on Nolgard

- [Nolgard home](https://nolgard.com): CVE search with exploit evidence and decisions
- [Methodology](https://nolgard.com/methodology): how decisions and priorities are computed
- [KEV RSS feed](https://nolgard.com/feed/kev.rss): new KEV entries with their decision
- [API documentation](https://nolgard.com/api)
