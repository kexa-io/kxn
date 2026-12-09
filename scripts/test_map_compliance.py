#!/usr/bin/env python3
"""Tests of scripts/map-compliance.py.

Run: python3 -I scripts/test_map_compliance.py
"""
import importlib.util
import sys
import tomllib
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("map_compliance", HERE / "map-compliance.py")
mc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mc)


def rule(name, description="", obj="o", prop="x", compliance=""):
    return (
        f'[[rules]]\nname = "{name}"\ndescription = "{description}"\nlevel = 2\nobject = "{obj}"\n'
        f'[[rules.conditions]]\nproperty = "{prop}"\ncondition = "EQUAL"\nvalue = 1\n{compliance}\n'
    )


def run(tmp, fname, body):
    path = Path(tmp) / fname
    path.write_text(body)
    _, new, rows = mc.process(path)
    return tomllib.loads(new)["rules"], new, rows


def iso_of(r):
    return [(c["control"], c.get("section")) for c in r.get("compliance", []) if c["framework"] == "ISO-27001"]


def soc2_of(r):
    return [c["control"] for c in r.get("compliance", []) if c["framework"] == "SOC2"]


class IsoMapping(unittest.TestCase):
    def setUp(self):
        import tempfile

        self.tmp = tempfile.mkdtemp()

    def control(self, name, description="", fname="x-cis.toml", obj="o", prop="x"):
        rules, _, _ = run(self.tmp, fname, rule(name, description, obj, prop))
        got = iso_of(rules[0])
        return got[0][0] if got else None

    def test_category_controls(self):
        cases = {
            ("mfa-enforced", "Ensure MFA is enabled for all users"): "A.8.5",
            ("root-login", "Ensure SSH root login is disabled"): "A.8.2",
            ("pw-len", "Ensure minimum password length is 14"): "A.5.17",
            ("stale-keys", "Ensure access keys unused for 45 days are disabled"): "A.5.18",
            ("bucket-public", "Ensure the bucket is not publicly accessible"): "A.8.3",
            ("fw-ssh", "Ensure no firewall rule allows 0.0.0.0/0 on port 22"): "A.8.20",
            ("netpol", "Ensure namespaces have network policies"): "A.8.22",
            ("db-backup", "Ensure automated backups are enabled"): "A.8.13",
            ("multi-az", "Ensure the database is Multi-AZ"): "A.8.14",
            ("tls12", "Ensure TLS 1.2 is the minimum version"): "A.8.24",
            ("kms", "Ensure disks are encrypted with a customer-managed KMS key"): "A.8.24",
            ("trail", "Ensure CloudTrail is enabled in all regions"): "A.8.15",
            ("alert-iam", "Ensure an alert exists for IAM policy changes"): "A.8.16",
            ("cve", "No package with a known CVE"): "A.8.8",
            ("av", "Ensure antivirus malware protection is enabled"): "A.8.7",
            ("branch", "Ensure branch protection requires a pull request review"): "A.8.32",
            ("apps", "Ensure third party apps need admin consent"): "A.8.2",
            ("market", "Ensure marketplace apps are restricted"): "A.5.19",
            ("ntp", "Ensure chrony time synchronization is configured"): "A.8.17",
            ("residency", "Ensure resources stay in an EU region (data residency)"): "A.5.34",
            ("motd", "Ensure the message of the day is configured"): "A.8.9",
        }
        for (name, desc), want in cases.items():
            with self.subTest(name=name):
                self.assertEqual(self.control(name, desc), want)

    def test_a_hand_mapped_rule_no_category_matches_gets_its_iso_block(self):
        def hand(nis2, soc2):
            return (
                f'[[rules.compliance]]\nframework = "NIS2"\ncontrol = "{nis2}"\nsection = "s"\n'
                f'[[rules.compliance]]\nframework = "SOC2"\ncontrol = "{soc2}"\nsection = "s"\n'
            )

        cases = {
            ("guardduty-on", "GuardDuty detector is enabled", "21.2.b", "CC7.2"): "A.8.16",
            ("waf-on", "A web application firewall is attached", "21.2.i", "CC6.6"): "A.8.20",
            ("volume-attached", "Volume is in use", "21.2.e", "CC7.1"): "A.8.9",
        }
        for (name, desc, nis2, soc2), want in cases.items():
            with self.subTest(name=name):
                rules, _, _ = run(self.tmp, "aws-x.toml", rule(name, desc, compliance=hand(nis2, soc2)))
                self.assertEqual([c for c, _ in iso_of(rules[0])], [want])
                # The hand-written NIS2 and SOC 2 blocks are kept, not doubled.
                fws = [c["framework"] for c in rules[0]["compliance"]]
                self.assertEqual(fws.count("NIS2"), 1)
                self.assertEqual(fws.count("SOC2"), 1)
        # No hand mapping and no category: still left alone.
        rules, _, _ = run(self.tmp, "aws-x.toml", rule("volume-attached", "Volume is in use"))
        self.assertEqual(iso_of(rules[0]), [])

    def test_every_control_has_an_official_title(self):
        for cat, base in mc.ISO_BASE.items():
            self.assertIn(base, mc.ISO, cat)
        for cat, refs in mc.ISO_REFINE.items():
            self.assertIn(cat, mc.MAP)
            for _, control in refs:
                self.assertIn(control, mc.ISO, control)
        self.assertEqual(set(mc.ISO_BASE), set(mc.MAP))
        # 2022 numbering only: A.5 to A.8, 93 controls in all.
        limits = {"5": 37, "6": 8, "7": 14, "8": 34}
        for control in list(mc.ISO) + list(mc.ISO_TITLES_EXTRA) + list(mc.ISO_2013.values()):
            _, theme, num = control.split(".")
            self.assertIn(theme, limits, control)
            self.assertTrue(1 <= int(num) <= limits[theme], control)
        self.assertEqual(sum(limits.values()), 93)

    def test_block_has_the_title(self):
        rules, _, _ = run(self.tmp, "x-cis.toml", rule("tls12", "Ensure TLS 1.2 is the minimum version"))
        self.assertEqual(iso_of(rules[0]), [("A.8.24", "Use of cryptography")])
        fws = [c["framework"] for c in rules[0]["compliance"]]
        self.assertEqual(fws, ["NIS2", "SOC2", "GDPR", "ISO-27001"])

    def test_performance_rule_is_availability(self):
        # Capacity: SOC 2 A1.1 and ISO A.8.6, no NIS2 nor GDPR block.
        rules, _, _ = run(self.tmp, "ssh-monitoring.toml", rule("cpu-high", "CPU usage above 90%"))
        self.assertEqual(soc2_of(rules[0]), ["A1.1"])
        self.assertEqual(iso_of(rules[0]), [("A.8.6", "Capacity management")])
        self.assertEqual([c["framework"] for c in rules[0]["compliance"]], ["SOC2", "ISO-27001"])
        # Health of a component: monitoring for anomalies, CC7.2 and A.8.16.
        rules, _, _ = run(self.tmp, "kubernetes.toml", rule("nodes-not-ready", "Nodes are not Ready"))
        self.assertEqual(soc2_of(rules[0]), ["CC7.2"])
        self.assertEqual(iso_of(rules[0])[0][0], "A.8.16")

    def test_tuning_advice_gets_nothing(self):
        self.assertIsNone(self.control("unused-index", "Index never used", fname="mysql-dba.toml"))
        self.assertIsNone(self.control("json-type", "Response has a JSON content type", fname="api-monitoring.toml"))

    def test_soc2_criterion_is_refined(self):
        cases = {
            ("stale-keys", "Ensure access keys unused for 45 days are disabled"): "CC6.2",
            ("no-admin", "Ensure no user has the AdministratorAccess policy"): "CC6.3",
            ("pw-len", "Ensure minimum password length is 14"): "CC6.1",
            ("malware", "Ensure antivirus is installed"): "CC6.8",
            ("signup", "Ensure self sign-up is disabled"): "CC6.2",
        }
        for (name, desc), want in cases.items():
            rules, _, _ = run(self.tmp, "x-cis.toml", rule(name, desc))
            self.assertEqual(soc2_of(rules[0]), [want], name)

    def test_generated_soc2_block_is_refined_hand_written_kept(self):
        gen = '[[rules.compliance]]\nframework = "SOC2"\ncontrol = "CC6.1"\nsection = "Logical access security and encryption"\n'
        rules, text, _ = run(self.tmp, "x-cis.toml", rule("no-admin", "Ensure no admin policy", compliance=gen))
        self.assertEqual(soc2_of(rules[0]), ["CC6.3"])
        path = Path(self.tmp) / "x-cis.toml"
        path.write_text(text)
        before, after, _ = mc.process(path)
        self.assertEqual(before, after)
        hand = '[[rules.compliance]]\nframework = "SOC2"\ncontrol = "CC6.1"\nsection = "Our own wording"\n'
        rules, _, _ = run(self.tmp, "x-cis.toml", rule("no-admin", "Ensure no admin policy", compliance=hand))
        self.assertEqual(soc2_of(rules[0]), ["CC6.1"])

    def test_hand_written_block_wins(self):
        hand = '[[rules.compliance]]\nframework = "ISO-27001"\ncontrol = "A.8.6"\nsection = "Capacity management"\n'
        rules, _, _ = run(self.tmp, "x-cis.toml", rule("tls12", "Ensure TLS 1.2 is used", compliance=hand))
        self.assertEqual(iso_of(rules[0]), [("A.8.6", "Capacity management")])

    def test_2013_ids_and_spellings_are_normalized(self):
        old = ('[[rules.compliance]]\nframework = "ISO 27001"\ncontrol = "A.12.4.1"\nsection = "Event logging"\n'
               '[[rules.compliance]]\nframework = "ISO/IEC 27001"\ncontrol = "A.10.1.2"\n')
        rules, text, _ = run(self.tmp, "x-cis.toml", rule("trail", "Ensure CloudTrail is on", compliance=old))
        self.assertEqual(iso_of(rules[0]), [("A.8.15", "Logging"), ("A.8.24", "Use of cryptography")])
        self.assertNotIn("A.12.4.1", text)
        # Idempotent: a second run changes nothing.
        path = Path(self.tmp) / "x-cis.toml"
        path.write_text(text)
        before, after, _ = mc.process(path)
        self.assertEqual(before, after)

    def test_other_frameworks_untouched(self):
        other = '[[rules.compliance]]\nframework = "ISO-9001"\ncontrol = "7.1"\nsection = "Resources"\n'
        rules, _, _ = run(self.tmp, "x-cis.toml", rule("tls12", "Ensure TLS 1.2 is used", compliance=other))
        sec = [c for c in rules[0]["compliance"] if c["framework"] == "ISO-9001"]
        self.assertEqual(sec, [{"framework": "ISO-9001", "control": "7.1", "section": "Resources"}])

    def test_shipped_packs_are_mapped(self):
        # Every rule with a NIS2 block also has an ISO 27001 block.
        for f in sorted(mc.RULES.glob("*.toml")):
            if f.name in mc.SKIP_FILES:
                continue
            for r in tomllib.loads(f.read_text()).get("rules", []) or []:
                fws = {mc.norm_fw(c.get("framework", "")) for c in r.get("compliance", []) or []}
                if "nis2" in fws:
                    self.assertIn("iso27001", fws, f"{f.name}: {r['name']}")


if __name__ == "__main__":
    unittest.main()
