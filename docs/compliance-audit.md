# Preparing a SOC 2 or NIS2 audit with kxn

This guide takes an infrastructure from "we need SOC 2" (or NIS2, or ISO
27001) to a report an auditor can read: every system in scope scanned with
the same rules, one table per framework, one row per control, and the
failing checks that explain each red row.

kxn gives evidence for the **technical** controls: access, MFA, encryption,
network exposure, logging, vulnerabilities, backups, capacity. The
governance and process parts of each framework (policies, risk analysis,
training, incident reporting, vendor contracts) are not configuration and
stay with your ISMS; [what kxn cannot check](compliance-frameworks.md#what-kxn-cannot-check)
lists them per framework.

## 1. List the systems in scope

An audit covers every system that stores or processes the data in scope, not
just the production cluster. Put each one in `kxn.toml` as a `[[targets]]`
entry; secrets stay out of the file with `${secret:...}` references
(environment, Vault, GCP Secret Manager, see [configuration](configuration.md)).

```toml
# kxn.toml

# Cloud accounts
[[targets]]
name = "aws-prod"
uri = "aws://eu-west-3"

[[targets]]
name = "azure-prod"
uri = "azure://<subscription-id>"

[[targets]]
name = "gcp-prod"
uri = "gcp://my-project"

# Identity and collaboration
[[targets]]
name = "microsoft-365"
uri = "m365://"

[[targets]]
name = "google-workspace"
uri = "googleworkspace://example.com"

[[targets]]
name = "github"
uri = "github://my-org"

# Clusters, hypervisors and servers
[[targets]]
name = "k8s-prod"
uri = "k8s://prod"                  # the "prod" context of your kubeconfig

[[targets]]
name = "proxmox-pve01"
uri = "ssh://root@pve01.internal"    # proxmox-security.toml reads pvesh here

[[targets]]
name = "web-01"
uri = "ssh://audit@web-01.internal"

# Databases and public endpoints
[[targets]]
name = "postgres-prod"
uri = "postgresql://kxn_audit:${secret:env:PG_AUDIT_PASSWORD}@db.internal:5432/postgres"

[[targets]]
name = "site"
uri = "https://www.example.com"
```

`kxn list-targets` prints what kxn read, passwords redacted.

## 2. Give kxn read-only access

kxn only reads. Give each target an account that can read the configuration
and nothing more:

| Platform | Access |
|----------|--------|
| AWS | a read-only role, such as the `SecurityAudit` managed policy |
| Azure | `Reader` and `Security Reader` on the subscription |
| Microsoft 365, Entra ID | an app registration with read-only Graph permissions, and the Global Reader role |
| Google Cloud, Google Workspace | read-only roles and scopes, see [providers](providers.md) and [Google Workspace](google-workspace.md) |
| Kubernetes | the RBAC of [`deploy/kubernetes/kxn-watch-readonly.yaml`](../deploy/kubernetes/kxn-watch-readonly.yaml) |
| Linux servers, Proxmox | an SSH key; some files and `pvesh` need root or passwordless `sudo -n` |
| Databases | a user that can read the server settings and the catalogs |

The exact permissions of every provider are in [providers](providers.md).

A rule whose data kxn could not read is reported **not evaluated**, never
passed: missing permissions show up in the report instead of hiding a gap.

## 3. Run the audit

```bash
kxn audit --framework soc2 -o html --output-file soc2-audit.html
kxn audit --framework nis2,iso27001 -o markdown --output-file nis2-iso.md
kxn audit ssh://root@pve01 k8s://prod --framework soc2      # targets given on the command line
```

`kxn audit` scans every target of `kxn.toml` once with the rule packs of its
provider, then merges the results by control. `--framework` keeps the rules
mapped to those frameworks (`soc2`, `nis2`, `gdpr`, `iso27001`, `pci-dss`...);
without it the report covers every framework the rules map to. Formats:
`text` (default), `markdown`, `html` (a standalone page), `json` (for your own
tooling or a GRC platform).

Exit code: `0` every evaluated check passed, `1` at least one failed, `2`
nothing could be evaluated (every target down or without rules), so a CI job
never reports an unread infrastructure as compliant.

## 4. Read the report

```
Audit | 3 target(s)
  fail         web-01 (ssh): 412 rules, 380 passed, 32 failed, 96 not evaluated
  pass         k8s-prod (kubernetes): 126 rules, 126 passed, 0 failed, 14 not evaluated
  not scanned  proxmox-pve01 (ssh): connection refused

SOC2 | 11 controls, 4 failing | 1287 checks: 1050 passed, 41 failed, 196 not evaluated
  Control     Section                                                 Pass    Fail     N/E  Status
  A1.1        Capacity management and monitoring of processing ca       22       1      10  FAIL
  A1.2        Backup and recovery infrastructure                          4       0      12  PASS
  CC6.1       Logical access security and encryption                    310      12      40  FAIL
  ...
```

- A **check** is one rule on one target. A rule that runs on ten servers is
  ten checks.
- A **control fails** when any target fails any of its rules. The HTML,
  Markdown and JSON reports list every failing (target, rule) pair under the
  control, with the number of resources in violation.
- **Not evaluated** (N/E): the target has none of the objects the rule reads
  (an Apache rule on a server without Apache), the data could not be read
  (permissions), or the target could not be scanned at all.
- **Not scanned** targets are listed first and never disappear from the
  report: fix the access, run again.

Fix, re-run, and keep each report: the sequence is the evidence that
findings are closed.

## 5. Keep the evidence over the audit period

A SOC 2 **Type II** report covers a period (3 to 12 months) and asks that the
controls operated during all of it; NIS2 asks for regular effectiveness
assessment (art. 21(2)(f)). One audit before the auditor arrives is not
enough. Two complementary ways:

**Continuous scans, stored.** `kxn watch` scans every target on its interval
and saves each cycle, with its date, to a backend
([alerting and saving](alerting-and-saving.md)):

```toml
[rules]
frameworks = ["SOC2", "NIS2"]

[[save]]
type = "postgres"
url = "postgresql://kxn:${secret:env:KXN_DB_PASSWORD}@db.internal:5432/kxn"
```

```bash
kxn watch -c kxn.toml
```

**A dated report on a schedule.** A monthly CI job (or cron) that runs
`kxn audit` and archives the HTML and JSON gives the auditor one document per
month:

```yaml
# .github/workflows/compliance.yml
on:
  schedule: [{ cron: "0 6 1 * *" }]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: curl -fsSL https://raw.githubusercontent.com/kexa-io/kxn/main/install.sh | sh
      - run: kxn audit --framework soc2 -o html --output-file soc2-$(date +%Y-%m).html || true
      - uses: actions/upload-artifact@v4
        with: { name: soc2-audit, path: "soc2-*.html", retention-days: 400 }
```

## 6. Which systems answer which controls

| SOC 2 | NIS2 | Systems that give the evidence |
|-------|------|--------------------------------|
| CC6.1 access, MFA, encryption at rest | 21.2.i, 21.2.j, 21.2.h | Entra ID / M365, Google Workspace, cloud IAM, databases, servers, Proxmox |
| CC6.2 removal of access | 21.2.i | cloud IAM (unused keys and roles), GitLab, Oracle |
| CC6.3 least privilege | 21.2.i | cloud IAM, Kubernetes RBAC, database grants, Proxmox API tokens |
| CC6.6 boundaries | 21.2.i | security groups, firewalls, public endpoints, Proxmox firewall |
| CC6.7 data in transit | 21.2.h | HTTPS endpoints, TLS of databases, mail (SPF, DKIM, DMARC) |
| CC6.8 malicious software | 21.2.e | Defender, M365 attachment and link scanning |
| CC7.1 vulnerabilities, hardening | 21.2.e | CIS packs, package CVEs, end-of-life versions |
| CC7.2 monitoring | 21.2.b | audit logs, alerts, health of nodes, pods and services |
| CC8.1 change management | 21.2.e | GitHub and GitLab branch protection and reviews |
| A1.1 capacity | – | the `*-monitoring` packs (CPU, memory, disks, connections) |
| A1.2 backups | 21.2.c | cloud backups and snapshots, database PITR, Proxmox backup jobs |

The full mapping, with rule counts per control, is in
[compliance frameworks](compliance-frameworks.md).

## What to give the auditor

- The `kxn audit` reports of the period (HTML for reading, JSON if they use
  a GRC tool), or access to the saved scans.
- `kxn.toml` (without secrets) as the inventory of systems in scope.
- The rule packs of the kxn version used (`kxn --version`, the `rules/`
  directory): every rule, its condition and its control mapping are plain
  TOML an auditor can read.
- Your own evidence for the controls kxn does not check.
