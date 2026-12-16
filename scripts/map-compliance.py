#!/usr/bin/env python3
"""Tag every security rule of rules/*.toml with NIS2, SOC 2, GDPR and ISO 27001 controls.

Usage: python3 scripts/map-compliance.py [--check] [--report]

Each rule is sorted into one control category from its name, description,
object and condition properties (CATEGORIES below, first match wins). The
category gives the NIS2 art. 21(2) measure, the SOC 2 Trust Services Criterion,
the GDPR article and the ISO/IEC 27001:2022 Annex A control (refined inside the
category by ISO_REFINE: privileged access is A.8.2, a password policy A.5.17);
a [[rules.compliance]] block is appended for each framework the rule does not
carry yet. A control a rule already has is kept, never replaced.

Existing ISO 27001 blocks are normalized: one framework name (ISO-27001), the
2022 Annex A numbering (a 2013 id such as A.12.4.1 becomes A.8.15) and the
official 2022 control title as section.

Only security rules are tagged. Performance and capacity rules (the
*-monitoring and *-dba packs: CPU, connections, cache hits...) match no
category and keep no new block, unless their text is about security (audit
logs, failed logins, TLS...).

--check   exit 1 when a file would change (CI: every rule is mapped)
--report  print the category and ISO 27001 control of every rule instead of
          writing files

The mapping is kept with the rules rather than generated at scan time so that
a reviewer can read, and override, every control of every rule: a hand-written
block for a framework is never touched.
"""
import glob
import re
import sys
import tomllib
from pathlib import Path

RULES = Path(__file__).resolve().parent.parent / "rules"

NIS2 = {
    "b": ("21.2.b", "Incident handling"),
    "c": ("21.2.c", "Business continuity"),
    "d": ("21.2.d", "Supply chain security"),
    "e": ("21.2.e", "Security in acquisition, development and maintenance"),
    "h": ("21.2.h", "Cryptography"),
    "i": ("21.2.i", "Access control and asset management"),
    "j": ("21.2.j", "Multi-factor authentication"),
}

# One wording per control, close to the text of the framework.
SOC2 = {
    "CC6.1": "Logical access security and encryption",
    "CC6.2": "Registration, authorization and removal of user access",
    "CC6.3": "Role-based access, least privilege and segregation of duties",
    "CC6.6": "Protection against threats from outside system boundaries",
    "CC6.7": "Protection of data in transmission",
    "CC6.8": "Prevention and detection of unauthorized or malicious software",
    "CC7.1": "Detection of configuration changes and vulnerabilities",
    "CC7.2": "Monitoring of system components for anomalies",
    "CC8.1": "Change management",
    "CC9.2": "Vendor and business partner risk",
    "A1.1": "Capacity management and monitoring of processing capacity",
    "A1.2": "Backup and recovery infrastructure",
    "C1.1": "Confidential information",
}

# An availability rule that checks that a component is up and healthy (rather
# than how much capacity it has left) is monitoring for anomalies.
HEALTH = (r"not.?ready|available|failed|crash|restart|oom|pending|\bdown\b|offline|online|"
          r"running|health|errors?\b|events?\b|stopped|5xx|50[234]|serving|unknown|"
          r"alert|deadlock|aborted|rollbacks?|timed.?out|timeout|refused|reachable|resolv|"
          r"listening|enabled|uptime|connect(ed|ion.?success)|\blogs?\b")

# Refinements of the SOC 2 criterion inside a category, on the rule's name
# and description (first match wins; the property names would mislead: a
# `password_last_used` column does not make a root account check about
# unused accounts), as ISO_REFINE does for ISO 27001: an auditor looks for
# evidence of each criterion, not of one CC6.1 that holds every access rule.
SOC2_REFINE = {
    "access": [
        # Removing unused accounts and keys: access is withdrawn when no
        # longer needed.
        (r"inactive|unused|stale|dormant|last.?(login|logon|used|activity)|"
         r"orphan|deprovision|offboard|disabled.?users?", "CC6.2"),
        (r"privileg|\badmin|administrator|superuser|\broles?\b|rbac|least|wildcard|cluster.?admin|"
         r"system.?masters|global.?admin|full.?access|\bsudo\b|\broot\b|\*:\*", "CC6.3"),
        # Other secrets and passwords stay "logical access security".
        (r"password|passwd|credential|api.?key|access.?key|ssh.?key|\btokens?\b|secret", "CC6.1"),
        # Who may create an account: self sign-up, registration approval.
        (r"sign.?up|self.?regist|registration", "CC6.2"),
    ],
    "vuln": [
        (r"malware|antivirus|anti.?virus|clamav|\bedr\b|defender.?for.?(endpoint|servers)", "CC6.8"),
    ],
    "supply": [
        (r"\badmin", "CC6.3"),
        (r"image|registry|provenance|digest|signed|signature", "CC6.8"),
    ],
    "availability": [
        (HEALTH, "CC7.2"),
    ],
}
GDPR = {
    "25": "Data protection by design and by default",
    "32.1.a": "Pseudonymisation and encryption of personal data",
    "32.1.b": "Confidentiality, integrity, availability and resilience of processing systems",
    "32.1.c": "Ability to restore availability and access to personal data",
    "33": "Notification of a personal data breach (detection)",
    "44": "Transfers of personal data to third countries",
}

# ISO/IEC 27001:2022 Annex A: the controls a configuration scan can give
# evidence for, with their official titles. The other Annex A controls are
# organizational (A.5), people (A.6) or physical (A.7) and need an audit of
# processes, people and premises, see docs/compliance-frameworks.md.
ISO = {
    "A.5.15": "Access control",
    "A.5.16": "Identity management",
    "A.5.17": "Authentication information",
    "A.5.18": "Access rights",
    "A.5.19": "Information security in supplier relationships",
    "A.5.34": "Privacy and protection of PII",
    "A.8.1": "User endpoint devices",
    "A.8.2": "Privileged access rights",
    "A.8.3": "Information access restriction",
    "A.8.4": "Access to source code",
    "A.8.5": "Secure authentication",
    "A.8.6": "Capacity management",
    "A.8.7": "Protection against malware",
    "A.8.8": "Management of technical vulnerabilities",
    "A.8.9": "Configuration management",
    "A.8.13": "Information backup",
    "A.8.14": "Redundancy of information processing facilities",
    "A.8.15": "Logging",
    "A.8.16": "Monitoring activities",
    "A.8.17": "Clock synchronization",
    "A.8.19": "Installation of software on operational systems",
    "A.8.20": "Networks security",
    "A.8.21": "Security of network services",
    "A.8.22": "Segregation of networks",
    "A.8.24": "Use of cryptography",
    "A.8.32": "Change management",
}

# ISO 27001:2013 Annex A ids still found in older packs, and the 2022 control
# that replaced them (ISO/IEC 27002:2022, Annex B correspondence table).
ISO_2013 = {
    "A.9.1.1": "A.5.15", "A.9.1.2": "A.5.15", "A.9.2.1": "A.5.16", "A.9.2.2": "A.5.18",
    "A.9.2.3": "A.8.2", "A.9.2.4": "A.5.17", "A.9.2.5": "A.5.18", "A.9.2.6": "A.5.18",
    "A.9.3.1": "A.5.17", "A.9.4.1": "A.8.3", "A.9.4.2": "A.8.5", "A.9.4.3": "A.5.17",
    "A.9.4.4": "A.8.18", "A.9.4.5": "A.8.4", "A.10.1.1": "A.8.24", "A.10.1.2": "A.8.24",
    "A.12.1.2": "A.8.32", "A.12.1.3": "A.8.6", "A.12.2.1": "A.8.7", "A.12.3.1": "A.8.13",
    "A.12.4.1": "A.8.15", "A.12.4.2": "A.8.15", "A.12.4.3": "A.8.15", "A.12.4.4": "A.8.17",
    "A.12.5.1": "A.8.19", "A.12.6.1": "A.8.8", "A.12.6.2": "A.8.19", "A.13.1.1": "A.8.20",
    "A.13.1.2": "A.8.21", "A.13.1.3": "A.8.22", "A.13.2.1": "A.5.14", "A.14.1.2": "A.8.26",
    "A.14.1.3": "A.8.26", "A.14.2.2": "A.8.32", "A.15.1.1": "A.5.19", "A.17.2.1": "A.8.14",
    "A.18.1.4": "A.5.34",
}
ISO_TITLES_EXTRA = {
    "A.5.14": "Information transfer",
    "A.8.18": "Use of privileged utility programs",
    "A.8.26": "Application security requirements",
}

# Base ISO control of each category, then (pattern, control) refinements on
# the rule's text: the first pattern that matches gives the control.
ISO_BASE = {
    "mfa": "A.8.5",
    "access": "A.5.15",
    "exposure": "A.8.20",
    "backup": "A.8.13",
    "transit": "A.8.24",
    "rest": "A.8.24",
    "logging": "A.8.15",
    "vuln": "A.8.8",
    "change": "A.8.32",
    "supply": "A.5.19",
    "hardening": "A.8.9",
    "residency": "A.5.34",
    "availability": "A.8.6",
}
# Applies to every category: a time source check is clock synchronization.
ISO_CLOCK = re.compile(r"\bntp\b|chrony|time.?sync|timesyncd|clock.?sync", re.I)
ISO_REFINE = {
    "access": [
        # The Permissions-Policy HTTP header restricts browser features: a
        # hardening setting, not access control.
        (r"permissions.?policy", "A.8.9"),
        # Permissions and ownership of files: who may read the configuration.
        (r"(file|dir|directory|folder).{0,30}(permission|owner|mode|access)|(permission|owner|mode)s?.{0,20}(on|of).{0,10}/|"
         r"\bchmod\b|\bchown\b|\bumask\b|world.?writ|sticky.?bit|suid|sgid", "A.8.3"),
        # Managed and compliant devices: Intune, Chrome OS, Endpoint Manager.
        (r"\bdevices?\b|intune|jailbr|enrol|chromeos|chrome.?os", "A.8.1"),
        (r"privileg|\badmin|administrator|\broot\b|sudo|superuser|owner|wildcard|cluster.?admin|"
         r"system.?masters|global.?admin|break.?glass|full.?access|\*:\*", "A.8.2"),
        # Removing unused accounts and keys is the review of access rights.
        (r"inactive|unused|stale|dormant|not.?used|last.?(login|logon|used|activity)", "A.5.18"),
        (r"password|passwd|credential|api.?key|access.?key|ssh.?key|\btokens?\b|secret", "A.5.17"),
        (r"login|logon|\bauth|session|lockout|sign.?in|idle.?timeout", "A.8.5"),
        (r"\busers?\b|accounts?\b|identit|guest|member|service.?account", "A.5.16"),
    ],
    "exposure": [
        (r"network.?polic|segment|segregat|isolat|peering", "A.8.22"),
        # A web application firewall (its "web ACL") filters network traffic.
        (r"\bwaf\b|wafv2|web.?acl", "A.8.20"),
        (r"bucket|blob|container.?acl|object|sharing|share|anonymous|allusers|allauthenticated|public.?read|"
         r"public.?access|\bacl\b|link", "A.8.3"),
    ],
    "backup": [
        (r"\blog.{0,10}replication|replication.{0,10}\blog", "A.8.15"),
        (r"replica|replication|multi.?az|geo.?redundan|zone.?redundan|high.?availab|failover", "A.8.14"),
    ],
    "logging": [
        (r"alert|monitor|siem|anomal|threat|guardduty|security.?center|defender|risk|detect", "A.8.16"),
    ],
    "vuln": [
        (r"malware|antivirus|anti.?virus|clamav|\bedr\b|defender.?for.?(endpoint|servers)", "A.8.7"),
    ],
    "supply": [
        (r"\badmin", "A.8.2"),
        (r"image|registry|provenance|digest", "A.8.19"),
    ],
    "availability": [
        (HEALTH, "A.8.16"),
    ],
}


def iso_control(cat, text):
    if ISO_CLOCK.search(text):
        return "A.8.17"
    for pat, control in ISO_REFINE.get(cat, []):
        if re.search(pat, text, re.I):
            return control
    return ISO_BASE[cat]

# category: (NIS2 key or None, SOC 2 control, GDPR article or None)
MAP = {
    "mfa": ("j", "CC6.1", "32.1.b"),
    "backup": ("c", "A1.2", "32.1.c"),
    "transit": ("h", "CC6.7", "32.1.a"),
    "rest": ("h", "CC6.1", "32.1.a"),
    "exposure": ("i", "CC6.6", "25"),
    "logging": ("b", "CC7.2", "33"),
    "vuln": ("e", "CC7.1", "32.1.b"),
    "change": ("e", "CC8.1", None),
    "supply": ("d", "CC9.2", None),
    "access": ("i", "CC6.1", "32.1.b"),
    "hardening": ("e", "CC7.1", "32.1.b"),
    "residency": ("i", "C1.1", "44"),
    # Availability and capacity monitoring of the *-monitoring, *-dba,
    # resources, kubernetes and proxmox packs: SOC 2 A1.1 (or CC7.2 for a
    # health check, see SOC2_REFINE) and ISO A.8.6 / A.8.16. NIS2 and GDPR
    # ask for continuity and resilience, which a CPU or uptime check does not
    # prove on its own: no block for them.
    "availability": (None, "A1.1", None),
}

# Ordered: the first category whose pattern matches the rule's text wins.
CATEGORIES = [
    ("residency", r"residen|data.?location"),
    ("mfa", r"\bmfa\b|multi.?factor|2fa|two.?factor|two.?step|2sv|phishing.?resistant|fido|authenticator app"),
    ("access", r"privileg|\bgrants?\b|password.?(polic|age|length|complex|expir|reuse|history|lockout|set|exist)|"
               r"(max|min).?password|have.?passwords?|lockout|activation.?approval|signup"),
    ("exposure", r"public.?(access|network|ip|endpoint|bucket|read|acl|blob|fork|binding|project)|"
                 r"anonymous|allusers|allauthenticated|internet"),
    ("backup", r"(?<!max)backup|snapshot|versioning|soft.?delete|point.?in.?time|\bpitr\b|archive_mode|archive_command|"
               r"geo.?redundan|multi.?az|purge.?protection|deletion.?protection|recovery|replica"),
    ("transit", r"\btls\b|dkim|dmarc|\bspf\b|\bssl|https|hsts|cipher|certificate|\bcerts?\b|x509|secure.?transport|"
                r"in.?transit|starttls|smtp.?auth"),
    ("rest", r"encrypt|\bkms\b|cmek|\bcmk\b|csek|\btde\b|(key|secret|credential|kms).{0,20}rotat|rotat.{0,20}(key|secret|credential)|rotation.?period|expir|secret|scram|md5|"
             r"password_encryption|hsm|key.?vault"),
    ("vuln", r"\bscan(s|ning)?\b|\bcve|vulnerab|\bkev\b|epss|patch|outdated|end.?of.?life|\beol\b|upgrade|updates?\b|"
             r"packages?\b|defender|malware|antivirus|secret.?scanning|version.?supported|unsupported"),
    ("logging", r"\blogs?\b|logging|\blog_|_log\b|audit|alert|cloudtrail|\btrail|flow.?log|syslog|journal|"
                r"diagnostic|monitor|siem|activity|failed.?login|auth.?fail|sign.?in.?risk|user.?risk"),
    ("change", r"branch|pull.?request|merge.?request|code.?review|codeowner|force.?push|signed.?commit|"
               r"protected.?tag|status.?check"),
    ("exposure", r"public|private.?(nodes|cluster|endpoint|access)|anonymous|internet|0\.0\.0\.0|\bbind|listen|expos|firewall|ingress|egress|"
                 r"network.?polic|\bports?\b|external.?sharing|sharing|allusers|allauthenticated|cors|"
                 r"guest|\bopen\b|whitelist|allowlist|authorized.?network|private.?endpoint|ip.?restrict"),
    ("supply", r"third.?party|marketplace|consent|outside.?collaborator|external.?collaborator|"
               r"image.?(digest|tag|provenance)|\bregistry\b|dependabot|oauth.?app|app.?registration|"
               r"cross.?tenant|supply"),
    ("access", r"user|role|admin|privileg|permission|grant|auth|password|passwd|account|root|sudo|superuser|"
               r"rbac|\biam\b|login|logon|session|token|api.?key|service.?account|owner|access|"
               r"wildcard|member|identity|\bsu\b|ssh.?key|least|device|compliant"),
]

# Packs whose rules are hardening controls even when no keyword matches.
HARDENING_PACK = re.compile(r"(cis|security|scuba|best-practices|hardening)", re.I)
# Packs of performance / capacity rules: only an explicit security match counts.
OPS_PACK = re.compile(r"(monitoring|dba|resources|^kubernetes\.toml$|^proxmox\.toml$)", re.I)
SKIP_FILES = {"compliance-mapping.toml"}
# In those ops packs, a rule is tagged only when its text names a security
# subject; "sessions high", "work_mem" or "schema size" are not controls.
OPS_SECURITY = re.compile(
    r"auth|password|\btls\b|\bssl|\bcerts?\b|certificate|cipher|hsts|anonymous|cors|\broot\b|scram|"
    r"permission|fail2ban|failed.?login|\bcve|\bkev\b|epss|backup|recovery.?dest|archive.?mode|"
    r"replication|version.?leak|default.?password|admin.?password|supported|end.?of.?life", re.I)
# ... unless it measures speed or load: replication lag, a slow backup.
OPS_PERF = re.compile(r"\blag\b|slow|unavailable|directory.?per|max.?wal.?senders", re.I)
# The other rules of those packs are availability evidence (SOC 2 A1.1 or
# CC7.2), except the ones about API hygiene, inventory or content ...
NOT_AVAILABILITY = re.compile(
    r"content.?type|version.?header|deprecat|\btags?\b|dashboards?.?exist|datasources?.?exist|"
    r"sensitive.?data|\bindex(es)?\b|fragment|myisam|engine|file.?per.?table|sparse|"
    r"directory.?per|performance.?schema|profil|gzip|compression|cache.?headers?", re.I)
# ... and, in the *-dba packs (tuning advice), the ones that are not about
# capacity: a missing index is not an availability control, a full disk is.
CAPACITY = re.compile(
    r"usage|near.?limit|too.?small|connections?|sessions?|\bspace\b|tablespace|capacity|disk|"
    r"memory|\bcpu\b|\bfull\b|size|cache|buffer|\blag\b|lock|queue|wal|temp", re.I)


def norm_fw(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def rule_text(rule):
    props = []

    def walk(conds):
        for c in conds or []:
            if isinstance(c, dict):
                if "property" in c:
                    props.append(str(c["property"]))
                walk(c.get("rules"))
                walk(c.get("conditions"))

    walk(rule.get("conditions"))
    obj = rule.get("object", "")
    # `user_audit` is the SSH provider's account inventory, not an audit log.
    if obj == "user_audit":
        obj = "users"
    parts = [rule.get("name", ""), rule.get("description", ""), obj, " ".join(props)]
    return " ".join(parts).replace("_", " ").replace("-", " ").lower() + " " + " ".join(props).lower()


# A rule no category matches but that carries a hand-written NIS2 and SOC 2
# mapping was judged a security rule by its author: its category is the one
# MAP gives that (NIS2, SOC 2) pair, so it gets the ISO 27001 block of that
# category too. CC7.1 with 21.2.e is both "vuln" and "hardening"; hardening is
# the reading of a rule no vulnerability keyword matched.
CATEGORY_OF_MAPPING = {}
for _cat, (_nis2, _soc2, _gdpr) in MAP.items():
    if _nis2 is None:
        continue
    CATEGORY_OF_MAPPING.setdefault((NIS2[_nis2][0], _soc2), _cat)
    # A SOC 2 block refined by SOC2_REFINE still tells the category.
    for _pat, _refined in SOC2_REFINE.get(_cat, []):
        CATEGORY_OF_MAPPING.setdefault((NIS2[_nis2][0], _refined), _cat)
CATEGORY_OF_MAPPING[("21.2.e", "CC7.1")] = "hardening"


def category_from_mapping(rule):
    controls = {norm_fw(c.get("framework", "")): c.get("control", "") for c in rule.get("compliance", []) or []}
    return CATEGORY_OF_MAPPING.get((controls.get("nis2"), controls.get("soc2")))


def availability(text, fname):
    """Category of a non-security rule of an ops pack: availability or none."""
    if NOT_AVAILABILITY.search(text):
        return None
    if "dba" in fname and not CAPACITY.search(text):
        return None
    return "availability"


def classify(rule, fname):
    text = rule_text(rule)
    # Workload health checks (pending pods, crash loops, OOM kills) are
    # availability monitoring, even in a CIS pack.
    if re.search(r"pending.?pods|crash.?loop|oom.?kill", text):
        return "availability"
    ops = bool(OPS_PACK.search(fname))
    if ops and (not OPS_SECURITY.search(text) or OPS_PERF.search(text)):
        return availability(text, fname)
    for cat, pat in CATEGORIES:
        if re.search(pat, text, re.I):
            return cat
    if HARDENING_PACK.search(fname) and not ops:
        return "hardening"
    return availability(text, fname) if ops else None


def soc2_control(cat, rule):
    text = f"{rule.get('name', '')} {rule.get('description', '')}".replace("_", " ").replace("-", " ")
    for pat, control in SOC2_REFINE.get(cat, []):
        if re.search(pat, text, re.I):
            return control
    return MAP[cat][1]


ISO_FW = "ISO-27001"
# Spellings of the framework name in older packs (compared after norm_fw).
ISO_NAMES = {"iso27001", "iso27001annexa", "isoiec27001", "iso270012022", "isoiec270012022", "iso27k"}
ISO_BLOCK = re.compile(
    r'(?P<head>framework\s*=\s*")(?P<fw>[^"]*)(?P<mid>"[ \t]*\n[ \t]*control\s*=\s*")(?P<ctl>[^"]*)"'
    r'(?P<sec>[ \t]*\n[ \t]*section\s*=\s*"[^"]*")?')


def iso_title(control):
    return ISO.get(control) or ISO_TITLES_EXTRA.get(control, "")


def normalize_iso(text):
    """One name, the 2022 numbering and the official title on every ISO block."""

    def fix(m):
        if norm_fw(m["fw"]) not in ISO_NAMES:
            return m[0]
        ctl = m["ctl"].strip()
        ctl = ISO_2013.get(ctl, ctl)
        title = iso_title(ctl)
        sec = m["sec"]
        if title:
            indent = re.match(r"[ \t]*\n([ \t]*)", m["mid"][1:]).group(1)
            sec = f'\n{indent}section = "{title}"'
        return f'{m["head"]}{ISO_FW}{m["mid"]}{ctl}"{sec or ""}'

    return ISO_BLOCK.sub(fix, text)


def block(indent, fw, control, section):
    return (f"\n{indent}[[rules.compliance]]\n{indent}framework = \"{fw}\"\n"
            f"{indent}control = \"{control}\"\n{indent}section = \"{section}\"\n")


def process(path, report=False):
    text = path.read_text()
    data = tomllib.loads(text)
    rules = data.get("rules")
    if not isinstance(rules, list) or not rules:
        return text, text, []
    # Start offset of each [[rules]] header, in file order.
    starts = [m.start() for m in re.finditer(r"(?m)^[ \t]*\[\[rules\]\][ \t]*$", text)]
    if len(starts) != len(rules):
        raise SystemExit(f"{path.name}: {len(starts)} [[rules]] headers for {len(rules)} rules")
    m = re.search(r"(?m)^([ \t]*)\[\[rules\.compliance\]\]", text)
    indent = m.group(1) if m else ""

    # Rename the SOC-2 spelling to SOC2 everywhere first, and normalize the
    # ISO 27001 blocks.
    new_text = normalize_iso(text.replace('framework = "SOC-2"', 'framework = "SOC2"'))
    starts = [m.start() for m in re.finditer(r"(?m)^[ \t]*\[\[rules\]\][ \t]*$", new_text)]
    bounds = starts + [len(new_text)]
    out, rows = [new_text[: bounds[0]]], []
    for i, rule in enumerate(rules):
        seg = new_text[bounds[i] : bounds[i + 1]]
        cat = classify(rule, path.name) or category_from_mapping(rule)
        iso = iso_control(cat, rule_text(rule)) if cat else None
        rows.append((path.name, rule.get("name", "?"), cat, iso))
        add = ""
        if cat is not None:
            have = {norm_fw(c.get("framework", "")) for c in rule.get("compliance", []) or []}
            nis2_key, base_soc2, gdpr = MAP[cat]
            soc2 = soc2_control(cat, rule)
            if nis2_key and "nis2" not in have:
                add += block(indent, "NIS2", *NIS2[nis2_key])
            if "soc2" not in have:
                add += block(indent, "SOC2", soc2, SOC2[soc2])
            elif soc2 != base_soc2:
                # A block this script wrote with the category's base criterion
                # (its exact wording) takes the refined one; a hand-written
                # block is kept.
                seg = re.sub(
                    r'(framework = "SOC2"\n[ \t]*control = ")' + re.escape(base_soc2) +
                    r'("\n[ \t]*section = ")' + re.escape(SOC2[base_soc2]) + '"',
                    lambda m: m[1] + soc2 + m[2] + SOC2[soc2] + '"', seg)
            if gdpr and "gdpr" not in have:
                add += block(indent, "GDPR", gdpr, GDPR[gdpr])
            if not have & ISO_NAMES:
                add += block(indent, ISO_FW, iso, iso_title(iso))
        if add:
            # Append after the rule's last line, keep the blank lines that
            # separated it from the next rule.
            body = seg.rstrip("\n")
            gap = seg[len(body):]
            seg = body + "\n" + add + gap[1:]
        out.append(seg)
    return text, "".join(out), rows


def strip_compliance(data):
    for r in data.get("rules", []) or []:
        r.pop("compliance", None)
    return data


def main():
    check = "--check" in sys.argv
    report = "--report" in sys.argv
    changed = []
    for f in sorted(RULES.glob("*.toml")):
        if f.name in SKIP_FILES:
            continue
        old, new, rows = process(f)
        if report:
            for r in rows:
                print(f"{r[2] or '-':10} {r[3] or '-':7} {r[0]:36} {r[1]}")
            continue
        if old == new:
            continue
        # The rewrite may only add compliance blocks: the rules are unchanged.
        if strip_compliance(tomllib.loads(old)) != strip_compliance(tomllib.loads(new)):
            raise SystemExit(f"{f.name}: rewrite changed more than compliance blocks")
        changed.append(f.name)
        if not check:
            f.write_text(new)
    if check and changed:
        print("not mapped, run scripts/map-compliance.py:", ", ".join(changed))
        sys.exit(1)
    if not report:
        print(f"{len(changed)} file(s) {'to update' if check else 'updated'}")


if __name__ == "__main__":
    main()
