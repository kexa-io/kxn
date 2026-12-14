# Compliance frameworks: NIS2, SOC 2, GDPR and ISO 27001

Every security rule kxn ships is mapped to the NIS2 measure, the SOC 2 Trust
Services Criterion, the GDPR article and the ISO/IEC 27001:2022 Annex A
control it gives evidence for, on every
platform: clouds, Microsoft 365, Google Workspace, Kubernetes, Linux servers,
databases, web servers, GitHub and GitLab, vaults. A scan can keep only the
rules of one framework and print, after its findings, a table per control.

kxn checks configurations. It gives continuous, dated evidence for the
technical measures of these frameworks; it does not cover their governance
and process parts (risk analysis, policies, training, incident reporting to an
authority, contracts with processors, records of processing). Those stay with
your ISMS, DPO and auditor. [What kxn cannot check](#what-kxn-cannot-check)
lists them.

## Coverage

Of the 1,893 rules in [`rules/`](../rules), on every provider:

| Framework | Rules mapped | Controls |
|-----------|-------------:|----------|
| NIS2, Directive (EU) 2022/2555, art. 21(2) | 1,636 | 21.2.b, c, d, e, f, g, h, i, j |
| SOC 2, Trust Services Criteria (2017) | 1,824 | CC6.1, CC6.2, CC6.3, CC6.6, CC6.7, CC6.8, CC7.1, CC7.2, CC8.1, CC9.2, A1.1, A1.2, C1.1 |
| GDPR, Regulation (EU) 2016/679 | 1,618 | art. 25, 32(1)(a), 32(1)(b), 32(1)(c), 33, 44 |
| ISO/IEC 27001:2022, Annex A | 1,824 | 22 controls of A.5 and A.8, [below](#isoiec-270012022-annex-a) |

Performance and capacity checks (CPU, connections, replication lag, a node
not ready...) are not security controls: they get no NIS2 or GDPR block, but
they are the evidence SOC 2 asks for availability (A1.1 capacity, CC7.2
monitoring) and ISO 27001 for capacity management and monitoring (A.8.6,
A.8.16). The rules left out are tuning advice (a missing index, a storage
engine) and API hygiene (a content type, a deprecation header). DORA, CIS, CISA SCuBA,
PCI DSS and NIST 800-53 mappings are kept where the packs had them.

To audit a whole infrastructure (every system in scope, one report by
control across all of them), see [preparing a SOC 2 or NIS2 audit](compliance-audit.md)
and `kxn audit`.

## Scan one framework

`--framework` keeps the rules mapped to a framework and adds a per-control
table after the findings. Case, spaces and dashes do not matter (`soc2`,
`SOC-2`); `rgpd` is accepted for GDPR, and `iso`, `iso27001`, `iso-27001` or
`"ISO/IEC 27001:2022"` for ISO 27001. Separate several with commas.

```bash
kxn ssh://admin@server --framework nis2
kxn azure://<subscription> --framework gdpr
kxn k8s://prod --framework nis2,soc2,gdpr
kxn gcp://<project> --framework iso               # ISO 27001:2022 Annex A
kxn list-rules -R rules --framework soc2          # which rules count for SOC 2
```

`kxn monitor`, `kxn watch` and `kxn scan` take the same option. In `kxn.toml`,
for `kxn watch`:

```toml
[rules]
frameworks = ["NIS2", "GDPR"]
```

Real output on a Linux test server (OpenSSH container), after the findings:

```
NIS2 | 4 controls | 237 rules: 32 passed, 34 failed, 171 not evaluated
  Control     Section                                                       Pass    Fail     N/E
  21.2.b      Incident handling                                                1       6      13
  21.2.e      Security in acquisition, development and maintenance            12      23      70
  21.2.h      Cryptography                                                     1       0      33
  21.2.i      Access control and asset management                             18       5      55
```

and on an Azure test subscription with `--framework gdpr`:

```
GDPR | 6 controls | 122 rules: 13 passed, 68 failed, 41 not evaluated
  Control     Section                                                       Pass    Fail     N/E
  25          Data protection by design and by default                         0       7      14
  32.1.a      Pseudonymisation and encryption of personal data                 5      14       6
  32.1.b      Confidentiality, integrity, availability and resilience of       5      27       8
  32.1.c      Ability to restore availability and access to personal dat       0       7       0
  33          Notification of a personal data breach (detection)               0      12       4
  44          Transfers of personal data to third countries                    3       1       9
```

A rule counts once per control: **Fail** when it has at least one violation,
**N/E** (not evaluated) when the target has none of the objects it reads (an
Apache rule on a server without Apache), **Pass** otherwise. The table is
printed with the text output; with `-o json` every violation carries its
`compliance` list instead.

## NIS2 (art. 21(2))

| Measure | What the rules check | Rules |
|---------|----------------------|------:|
| 21.2.a Risk analysis and security policies | Process: not checked | 0 |
| 21.2.b Incident handling | Audit logs on, kept and exported; alerts on security events; failed logins | 197 |
| 21.2.c Business continuity | Backups, point-in-time recovery, versioning, soft delete, replication | 82 |
| 21.2.d Supply chain security | Third-party apps and consent, marketplace apps, cross-tenant access | 8 |
| 21.2.e Secure acquisition, development and maintenance | Hardening (CIS), patches and CVEs, branch protection and reviews | 369 |
| 21.2.f Effectiveness assessment | The scans themselves, with history in a [save backend](alerting-and-saving.md) | 1 |
| 21.2.g Cyber hygiene and training | Password and key hygiene (the training part is a process) | 24 |
| 21.2.h Cryptography | TLS versions and ciphers, encryption at rest, KMS keys and their rotation | 245 |
| 21.2.i Access control and asset management | Least privilege, admin accounts, public exposure, inventory, data residency | 691 |
| 21.2.j Multi-factor authentication | MFA enforced, phishing-resistant methods | 20 |

## SOC 2

| Criterion | What the rules check | Rules |
|-----------|----------------------|------:|
| CC6.1 Logical access security and encryption | Accounts, MFA, passwords, keys, encryption at rest | 476 |
| CC6.2 Registration, authorization and removal of user access | Unused accounts, keys and roles removed; who may sign up | 9 |
| CC6.3 Role-based access, least privilege and segregation of duties | Admin and root accounts, wildcard and privileged roles, privileged API tokens | 162 |
| CC6.6 Protection against threats from outside system boundaries | Public endpoints, firewalls, network policies, open ports | 187 |
| CC6.7 Protection of data in transmission | TLS, HSTS, certificates, mail authentication (SPF, DKIM, DMARC) | 148 |
| CC6.8 Prevention and detection of unauthorized or malicious software | Anti-malware, attachment and link scanning | 5 |
| CC7.1 Detection of configuration changes and vulnerabilities | Hardening baselines, CVEs, patches, vulnerability scanning | 355 |
| CC7.2 Monitoring of system components for anomalies | Audit logs, alerting, log retention; health of nodes, pods, services and databases | 265 |
| CC8.1 Change management | Branch protection, required reviews and status checks, signed commits | 8 |
| CC9.2 Vendor and business partner risk | Third-party apps, consent, external collaborators | 8 |
| A1.1 Capacity management and monitoring of processing capacity | CPU, memory, disk, connections, tablespaces, response times, Kubernetes requests and limits | 104 |
| A1.2 Backup and recovery infrastructure | Backups, recovery, replication, guests no backup job covers | 83 |
| C1.1 Confidential information | Data residency | 14 |

## GDPR

| Article | What the rules check | Rules |
|---------|----------------------|------:|
| 25 Data protection by design and by default | Nothing public by default: buckets, databases, sharing, anonymous access | 189 |
| 32(1)(a) Pseudonymisation and encryption | Encryption at rest and in transit, key management | 267 |
| 32(1)(b) Confidentiality, integrity, availability and resilience | Access control, MFA, hardening, patching | 881 |
| 32(1)(c) Restore availability and access | Backups and recovery | 83 |
| 33 Personal data breach notification | Detection: audit logs and alerts, without which a breach cannot be reported within 72 hours | 184 |
| 44 Transfers to third countries | Data residency, see below | 14 |

## ISO/IEC 27001:2022 Annex A

Controls use the 2022 numbering (A.5 organizational, A.6 people, A.7
physical, A.8 technological) and their official titles. The 2013 ids an older
pack may carry (A.9.4.2, A.10.1.2, A.12.4.1...) are rewritten by the script to
the 2022 control that replaced them (A.8.5, A.8.24, A.8.15...), following the
correspondence table of ISO/IEC 27002:2022 Annex B. Within a category the
control is refined from the rule's text: an admin or root account is A.8.2,
a password policy A.5.17, a public bucket A.8.3, a Kubernetes network policy
A.8.22, a replica A.8.14, an alert A.8.16.

The 19 ISO blocks the packs had before already used the 2022 ids; their
sections now carry the official titles (`Use of cryptography`, not
`Cryptography`), and the four CPU, memory, disk and OOM rules of
`monitoring.toml` moved from A.8.15 Logging to A.8.6 Capacity management,
which is what they measure.

| Control | What the rules check | Rules |
|---------|----------------------|------:|
| A.5.15 Access control | Roles, grants, conditional access, IAM policies | 57 |
| A.5.16 Identity management | Users, guests, service accounts, who may create them | 79 |
| A.5.17 Authentication information | Password length, age, reuse, lockout; key and token hygiene | 86 |
| A.5.18 Access rights | Inactive accounts and stale access keys removed | 8 |
| A.5.19 Information security in supplier relationships | Third-party and marketplace apps, outside collaborators | 8 |
| A.5.34 Privacy and protection of PII | Data residency in the EU ([below](#data-residency-gdpr-art-44)) | 14 |
| A.8.1 User endpoint devices | Managed, compliant and enrolled devices (Intune, Chrome OS) | 19 |
| A.8.2 Privileged access rights | Admin and root accounts, privileged containers, wildcard roles | 132 |
| A.8.3 Information access restriction | Public buckets and datasets, external sharing, anonymous access, file permissions | 113 |
| A.8.5 Secure authentication | MFA, SSH and database authentication, sign-in frequency | 102 |
| A.8.6 Capacity management | CPU, memory, disk, connections, tablespaces, response times | 105 |
| A.8.7 Protection against malware | Anti-malware, attachment and link scanning, Defender plans | 8 |
| A.8.8 Management of technical vulnerabilities | CVEs, CISA KEV, patches, end-of-life versions, vulnerability scanning | 64 |
| A.8.9 Configuration management | CIS hardening baselines, HTTP security headers | 282 |
| A.8.13 Information backup | Backups, point-in-time recovery, versioning, soft delete | 53 |
| A.8.14 Redundancy of information processing facilities | Replicas, Multi-AZ, geo-redundant storage | 33 |
| A.8.15 Logging | Audit logs on, kept and exported; CloudTrail, flow logs, log settings | 133 |
| A.8.16 Monitoring activities | Alerts on security events, risk policies, threat detection; health of components | 135 |
| A.8.20 Networks security | Firewalls, open ports, authorized networks, WAF | 114 |
| A.8.22 Segregation of networks | Network policies, isolation | 4 |
| A.8.24 Use of cryptography | TLS, ciphers, certificates, HSTS, encryption at rest, KMS keys and rotation | 267 |
| A.8.32 Change management | Branch protection, required reviews and status checks | 8 |

A.8.17 Clock synchronization is mapped when a rule checks a time source (NTP,
chrony); no shipped rule does today. Coverage per provider (rules with an ISO
27001 block / rules of that provider's packs; the rest are tuning advice):

| Platform | Rules | | Platform | Rules |
|----------|------:|-|----------|------:|
| AWS | 393 / 393 | | Microsoft 365, Intune | 189 / 189 |
| Azure, Entra ID | 128 / 128 | | Google Workspace | 175 / 175 |
| Google Cloud | 104 / 104 | | GitHub, GitLab | 26 / 26 |
| Kubernetes | 126 / 126 | | Docker | 31 / 31 |
| Linux and Windows hosts | 129 / 129 | | Apache, Nginx | 61 / 61 |
| PostgreSQL | 64 / 78 | | MySQL | 64 / 80 |
| Oracle | 115 / 130 | | MongoDB | 42 / 56 |
| Cassandra | 19 / 19 | | HTTP, APIs | 78 / 85 |
| gRPC | 35 / 35 | | Vault, CVE feeds | 11 / 11 |
| Grafana | 14 / 16 | | Proxmox, Harbor, database logs | 20 / 21 |

Real output of `kxn https://example.com --framework iso` (the IANA example
domain), after the findings:

```
ISO-27001 | 4 controls | 32 rules: 25 passed, 7 failed, 0 not evaluated
  Control     Section                                                       Pass    Fail     N/E
  A.8.8       Management of technical vulnerabilities                          1       0       0
  A.8.9       Configuration management                                         5       3       0
  A.8.20      Networks security                                                0       3       0
  A.8.24      Use of cryptography                                             19       1       0
```

## Data residency (GDPR art. 44)

Two packs check that resources live in the EU or the EEA:

- [`rules/gcp-data-residency.toml`](../rules/gcp-data-residency.toml): every
  Google Cloud resource (Cloud Asset Inventory), by its location. EU regions
  and zones, the `eu` multi-region and `global` pass, as does an asset with no
  location at all (an API key).
- [`rules/azure-data-residency.toml`](../rules/azure-data-residency.toml):
  13 Azure types that hold data (storage, SQL, PostgreSQL, MySQL, Cosmos DB,
  VMs and disks, App Service, AKS, Key Vault, registries, Log Analytics,
  backup vaults), by region.

London (`europe-west2`, `uksouth`) and Zurich (`europe-west6`,
`switzerlandnorth`) are outside the EU. The UK and Switzerland have an
adequacy decision (art. 45), so a transfer there needs no extra safeguard:
copy the pack, add those regions to the lists, and load your copy with `-R`.

AWS is scanned one region at a time (`aws://eu-west-3`), so there is no
residency rule for it: scan the regions you use and check that each is in the
EU. Microsoft 365 and Google Workspace data location is a tenant setting that
no API exposes in a way kxn reads today.

## How the mappings are made

[`scripts/map-compliance.py`](../scripts/map-compliance.py) sorts each rule
into one control category (MFA, backups, encryption in transit or at rest,
public exposure, logging, vulnerabilities, change management, supply chain,
access, hardening, data residency, availability) from its name, description, object and
properties, and writes the NIS2, SOC 2, GDPR and ISO 27001 blocks of that
category into the rule file. A block a rule already has for a framework is
never replaced, so a hand-written mapping always wins; the only rewrite of an
existing block is the ISO 27001 normalization above (name, 2022 id, title),
and the SOC 2 refinement: a SOC 2 block the script wrote with its category's
base criterion (CC6.1 for access, with the script's exact wording) takes the
finer one the rule's name and description give (CC6.2 for an unused key,
CC6.3 for an admin role, CC6.8 for anti-malware).
A rule no category matches but whose author wrote its NIS2 and SOC 2 blocks
by hand (GuardDuty enabled, an unattached volume) takes the category those
two controls give, and gets the ISO 27001 block of that category. Since the
mapping follows the category, a new pack is mapped by running the
script again. CI runs the script with `--check`: a new security rule
without its mappings fails the build.

```bash
python3 scripts/map-compliance.py            # add the missing blocks
python3 scripts/map-compliance.py --report   # category and ISO control of every rule
python3 scripts/test_map_compliance.py       # tests of the mapping
```

## What kxn cannot check

- **NIS2:** risk analysis and security policies (21.2.a), training (21.2.g),
  incident reporting to the CSIRT within 24 and 72 hours (art. 23), management
  body accountability (art. 20).
- **SOC 2:** control environment and risk assessment (CC1 to CC5), vendor
  contracts, the audit itself by a CPA firm.
- **GDPR:** lawful basis and consent (art. 6 and 7), data subject rights
  (art. 12 to 22), records of processing (art. 30), DPIA (art. 35), DPO
  (art. 37), processor contracts (art. 28), retention periods of personal data
  (art. 5(1)(e)), which depend on what each store holds.
- **ISO 27001:2022:** the ISMS clauses 4 to 10 (context, leadership, risk
  assessment and treatment, statement of applicability, internal audit,
  management review); most organizational controls (A.5.1 to A.5.14, A.5.20
  to A.5.33, A.5.35 to A.5.37: policies, roles, threat intelligence, asset
  inventory and classification, supplier contracts, incident management,
  business continuity planning, legal requirements, independent review); all
  people controls (A.6.1 to A.6.8: screening, terms of employment, awareness
  and training, disciplinary process, remote working, event reporting); all
  physical controls (A.7.1 to A.7.14: perimeters, entry, offices, monitoring,
  equipment, storage media, cabling, disposal); and the technological controls
  that are about a process rather than a setting: A.8.10 Information deletion,
  A.8.11 Data masking, A.8.12 Data leakage prevention, A.8.25 to A.8.31 and
  A.8.33 (secure development life cycle, secure coding, security testing,
  outsourced development, environment separation, test information), A.8.34
  (audit testing). kxn's scans, kept in a save backend, are evidence for the
  monitoring of the controls it does check (clause 9.1).
