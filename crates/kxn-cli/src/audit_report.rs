//! Consolidated compliance report of `kxn audit`: every target, one table per
//! framework, one row per control.
//!
//! The per-target table of `--framework` answers "how does this server do on
//! NIS2"; an auditor asks "how does the organization do on SOC 2 CC6.1",
//! across every system in scope. Here a check is one rule on one target: a
//! control fails when any target fails any of its rules, and the report lists
//! each failing (target, rule) pair so the evidence can be traced back.

use std::collections::{BTreeMap, HashMap, HashSet};

use kxn_rules::{same_framework, RuleFile};
use serde::Serialize;

use crate::commands::watch::ScanSummary;
use crate::table::{BOLD, DIM, GREEN, RED, RESET, YELLOW};

/// One target of the audit, scanned or not.
pub struct TargetResult {
    pub name: String,
    pub provider: String,
    pub files: Vec<(String, RuleFile)>,
    /// `None` when the target could not be scanned; `error` says why.
    pub summary: Option<ScanSummary>,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct Report {
    pub generated_at: String,
    pub kxn_version: String,
    pub targets: Vec<TargetStatus>,
    pub frameworks: Vec<FrameworkReport>,
}

#[derive(Serialize)]
pub struct TargetStatus {
    pub name: String,
    pub provider: String,
    pub rules: usize,
    pub passed: usize,
    pub failed: usize,
    pub not_evaluated: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct FrameworkReport {
    pub framework: String,
    pub controls_total: usize,
    pub controls_failing: usize,
    /// (target, rule) checks, over every control of the framework.
    pub passed: usize,
    pub failed: usize,
    pub not_evaluated: usize,
    pub controls: Vec<ControlReport>,
}

#[derive(Serialize)]
pub struct ControlReport {
    pub control: String,
    pub section: String,
    /// `fail` (a check failed), `pass` (at least one check passed, none
    /// failed) or `not_evaluated` (no target has what the rules read).
    pub status: &'static str,
    pub passed: usize,
    pub failed: usize,
    pub not_evaluated: usize,
    pub failing: Vec<Finding>,
}

#[derive(Serialize, Clone)]
pub struct Finding {
    pub target: String,
    pub rule: String,
    pub description: String,
    pub level: String,
    /// Resources of the target that violate the rule.
    pub resources: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Verdict {
    Pass,
    Fail,
    NotEvaluated,
}

/// Natural order of control ids, shared with the per-target report.
fn control_key(id: &str) -> Vec<(u8, u64, String)> {
    let mut key = Vec::new();
    let mut num = String::new();
    let mut txt = String::new();
    for ch in id.chars() {
        if ch.is_ascii_digit() {
            if !txt.is_empty() {
                key.push((1, 0, std::mem::take(&mut txt)));
            }
            num.push(ch);
        } else {
            if !num.is_empty() {
                key.push((0, num.parse().unwrap_or(u64::MAX), String::new()));
                num.clear();
            }
            txt.push(ch);
        }
    }
    if !num.is_empty() {
        key.push((0, num.parse().unwrap_or(u64::MAX), String::new()));
    }
    if !txt.is_empty() {
        key.push((1, 0, txt));
    }
    key
}

#[derive(Default)]
struct ControlAcc {
    sections: BTreeMap<String, usize>,
    /// (target index, rule name) -> verdict; a rule mapped twice to the same
    /// control on a target counts once.
    checks: BTreeMap<(usize, String), Verdict>,
}

/// Rules that failed, rules that passed, and (violating resources, level) of
/// each failing rule, for one target.
type TargetVerdicts<'a> = (HashSet<&'a str>, HashSet<&'a str>, HashMap<&'a str, (usize, String)>);

pub fn build(targets: &[TargetResult], frameworks: &[String], generated_at: String) -> Report {
    // Verdict and violating resource count of every rule, per target.
    let per_target: Vec<TargetVerdicts> = targets
        .iter()
        .map(|t| match &t.summary {
            Some(s) => {
                let mut hits: HashMap<&str, (usize, String)> = HashMap::new();
                for v in &s.violations {
                    let e = hits
                        .entry(v.rule.as_str())
                        .or_insert((0, v.level_label.clone()));
                    e.0 += 1;
                }
                let failing = hits.keys().copied().collect();
                let skipped = s.not_evaluated_rules.iter().map(String::as_str).collect();
                (failing, skipped, hits)
            }
            None => Default::default(),
        })
        .collect();

    let mut reports = Vec::new();
    for wanted in frameworks {
        let mut name: Option<String> = None;
        let mut controls: BTreeMap<String, ControlAcc> = BTreeMap::new();
        let mut descriptions: HashMap<String, String> = HashMap::new();
        for (ti, t) in targets.iter().enumerate() {
            let (failing, skipped, _) = &per_target[ti];
            for (_, rf) in &t.files {
                for rule in &rf.rules {
                    for c in rule
                        .compliance
                        .iter()
                        .filter(|c| same_framework(wanted, &c.framework))
                    {
                        name.get_or_insert_with(|| c.framework.clone());
                        let id = if c.control.is_empty() {
                            "-".to_string()
                        } else {
                            c.control.clone()
                        };
                        let acc = controls.entry(id).or_default();
                        if let Some(sec) = c.section.as_deref().filter(|s| !s.is_empty()) {
                            *acc.sections.entry(sec.to_string()).or_default() += 1;
                        }
                        let verdict = if t.summary.is_none() || skipped.contains(rule.name.as_str())
                        {
                            Verdict::NotEvaluated
                        } else if failing.contains(rule.name.as_str()) {
                            Verdict::Fail
                        } else {
                            Verdict::Pass
                        };
                        // A rule both failing and not evaluated (two objects)
                        // failed: the failure wins.
                        let slot = acc.checks.entry((ti, rule.name.clone())).or_insert(verdict);
                        if verdict == Verdict::Fail {
                            *slot = Verdict::Fail;
                        }
                        descriptions
                            .entry(rule.name.clone())
                            .or_insert_with(|| rule.description.clone());
                    }
                }
            }
        }
        let Some(name) = name else { continue };

        let mut ids: Vec<String> = controls.keys().cloned().collect();
        ids.sort_by_key(|id| control_key(id));
        let mut out = FrameworkReport {
            framework: name,
            controls_total: ids.len(),
            controls_failing: 0,
            passed: 0,
            failed: 0,
            not_evaluated: 0,
            controls: Vec::new(),
        };
        // Framework totals count each (target, rule) once, even when the rule
        // maps to several controls.
        let mut seen: BTreeMap<(usize, String), Verdict> = BTreeMap::new();
        for id in ids {
            let acc = &controls[&id];
            let count = |v: Verdict| acc.checks.values().filter(|x| **x == v).count();
            let (pass, fail, ne) = (
                count(Verdict::Pass),
                count(Verdict::Fail),
                count(Verdict::NotEvaluated),
            );
            let mut failing: Vec<Finding> = acc
                .checks
                .iter()
                .filter(|(_, v)| **v == Verdict::Fail)
                .map(|((ti, rule), _)| {
                    let (resources, level) = per_target[*ti]
                        .2
                        .get(rule.as_str())
                        .cloned()
                        .unwrap_or((0, String::new()));
                    Finding {
                        target: targets[*ti].name.clone(),
                        rule: rule.clone(),
                        description: descriptions.get(rule).cloned().unwrap_or_default(),
                        level,
                        resources,
                    }
                })
                .collect();
            failing.sort_by(|a, b| a.target.cmp(&b.target).then_with(|| a.rule.cmp(&b.rule)));
            for (k, v) in &acc.checks {
                let slot = seen.entry(k.clone()).or_insert(*v);
                if *v == Verdict::Fail {
                    *slot = Verdict::Fail;
                }
            }
            let status = if fail > 0 {
                out.controls_failing += 1;
                "fail"
            } else if pass > 0 {
                "pass"
            } else {
                "not_evaluated"
            };
            let section = acc
                .sections
                .iter()
                .max_by_key(|(_, n)| **n)
                .map(|(s, _)| s.clone())
                .unwrap_or_default();
            out.controls.push(ControlReport {
                control: id,
                section,
                status,
                passed: pass,
                failed: fail,
                not_evaluated: ne,
                failing,
            });
        }
        out.passed = seen.values().filter(|v| **v == Verdict::Pass).count();
        out.failed = seen.values().filter(|v| **v == Verdict::Fail).count();
        out.not_evaluated = seen
            .values()
            .filter(|v| **v == Verdict::NotEvaluated)
            .count();
        reports.push(out);
    }

    // Counted per rule, like the controls: the scan summary counts failed
    // resources, which would not add up with the rule total.
    let target_status = targets
        .iter()
        .zip(&per_target)
        .map(|(t, (failing, skipped, _))| {
            let names: HashSet<&str> = t
                .files
                .iter()
                .flat_map(|(_, rf)| rf.rules.iter().map(|r| r.name.as_str()))
                .collect();
            let (mut passed, mut failed, mut not_evaluated) = (0, 0, 0);
            for n in &names {
                if t.summary.is_none() || (skipped.contains(n) && !failing.contains(n)) {
                    not_evaluated += 1;
                } else if failing.contains(n) {
                    failed += 1;
                } else {
                    passed += 1;
                }
            }
            TargetStatus {
                name: t.name.clone(),
                provider: t.provider.clone(),
                rules: names.len(),
                passed,
                failed,
                not_evaluated,
                error: t.error.clone(),
            }
        })
        .collect();

    Report {
        generated_at,
        kxn_version: crate::VERSION.to_string(),
        targets: target_status,
        frameworks: reports,
    }
}

/// Frameworks with a control id in the rules of any target, most used first.
pub fn frameworks_in(targets: &[TargetResult]) -> Vec<String> {
    let all: Vec<(String, RuleFile)> = targets
        .iter()
        .flat_map(|t| t.files.iter().cloned())
        .collect();
    crate::compliance_report::frameworks_in(&all)
}

// --- Renderers --------------------------------------------------------------

pub fn render_text(r: &Report) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "\n{BOLD}Audit{RESET} {DIM}|{RESET} {} target(s)\n",
        r.targets.len()
    ));
    for t in &r.targets {
        match &t.error {
            Some(e) => out.push_str(&format!("  {RED}not scanned{RESET}  {} ({}): {e}\n", t.name, t.provider)),
            None => out.push_str(&format!(
                "  {}  {} ({}): {} rules, {GREEN}{} passed{RESET}, {RED}{} failed{RESET}, {} not evaluated\n",
                if t.failed > 0 {
                    format!("{RED}fail{RESET}       ")
                } else if t.passed == 0 {
                    // Nothing could be checked: not a pass.
                    format!("{YELLOW}n/e{RESET}        ")
                } else {
                    format!("{GREEN}pass{RESET}       ")
                },
                t.name,
                t.provider,
                t.rules,
                t.passed,
                t.failed,
                t.not_evaluated
            )),
        }
    }
    for f in &r.frameworks {
        out.push_str(&format!(
            "\n{BOLD}{}{RESET} {DIM}|{RESET} {} controls, {RED}{} failing{RESET} {DIM}|{RESET} {} checks: {GREEN}{} passed{RESET}, {RED}{} failed{RESET}, {} not evaluated\n",
            f.framework,
            f.controls_total,
            f.controls_failing,
            f.passed + f.failed + f.not_evaluated,
            f.passed,
            f.failed,
            f.not_evaluated
        ));
        out.push_str(&format!(
            "{BOLD}  {:10}  {:52}  {:>6}  {:>6}  {:>6}  {:6}{RESET}\n",
            "Control", "Section", "Pass", "Fail", "N/E", "Status"
        ));
        for c in &f.controls {
            let section: String = c.section.chars().take(52).collect();
            let status = match c.status {
                "fail" => format!("{RED}FAIL{RESET}"),
                "pass" => format!("{GREEN}PASS{RESET}"),
                _ => format!("{YELLOW}N/E{RESET}"),
            };
            out.push_str(&format!(
                "  {:10}  {section:52}  {:>6}  {:>6}  {:>6}  {status}\n",
                c.control, c.passed, c.failed, c.not_evaluated
            ));
        }
    }
    out
}

pub fn render_markdown(r: &Report) -> String {
    let mut out = format!(
        "# Compliance audit\n\nGenerated {} by kxn {}.\n\n## Targets\n\n| Target | Provider | Rules | Passed | Failed | Not evaluated |\n|---|---|---:|---:|---:|---:|\n",
        r.generated_at, r.kxn_version
    );
    for t in &r.targets {
        match &t.error {
            Some(e) => out.push_str(&format!(
                "| {} | {} | not scanned: {} | | | |\n",
                md(&t.name),
                t.provider,
                md(e)
            )),
            None => out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                md(&t.name),
                t.provider,
                t.rules,
                t.passed,
                t.failed,
                t.not_evaluated
            )),
        }
    }
    for f in &r.frameworks {
        out.push_str(&format!(
            "\n## {}\n\n{} controls, {} failing. {} checks: {} passed, {} failed, {} not evaluated.\n\n| Control | Section | Pass | Fail | N/E | Status |\n|---|---|---:|---:|---:|---|\n",
            f.framework,
            f.controls_total,
            f.controls_failing,
            f.passed + f.failed + f.not_evaluated,
            f.passed,
            f.failed,
            f.not_evaluated
        ));
        for c in &f.controls {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                c.control,
                md(&c.section),
                c.passed,
                c.failed,
                c.not_evaluated,
                c.status.replace('_', " ")
            ));
        }
        let failing: Vec<&ControlReport> = f
            .controls
            .iter()
            .filter(|c| !c.failing.is_empty())
            .collect();
        if !failing.is_empty() {
            out.push_str("\n### Failing checks\n\n| Control | Target | Rule | Level | Resources |\n|---|---|---|---|---:|\n");
            for c in failing {
                for x in &c.failing {
                    out.push_str(&format!(
                        "| {} | {} | `{}` {} | {} | {} |\n",
                        c.control,
                        md(&x.target),
                        x.rule,
                        md(&x.description),
                        x.level,
                        x.resources
                    ));
                }
            }
        }
    }
    out
}

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn render_html(r: &Report) -> String {
    let mut body = String::new();
    body.push_str("<h2>Targets</h2><table><tr><th>Target</th><th>Provider</th><th class=n>Rules</th><th class=n>Passed</th><th class=n>Failed</th><th class=n>Not evaluated</th></tr>");
    for t in &r.targets {
        match &t.error {
            Some(e) => body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td colspan=4 class=fail>not scanned: {}</td></tr>",
                esc(&t.name),
                esc(&t.provider),
                esc(e)
            )),
            None => body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td class=n>{}</td><td class=n>{}</td><td class=\"n{}\">{}</td><td class=n>{}</td></tr>",
                esc(&t.name),
                esc(&t.provider),
                t.rules,
                t.passed,
                if t.failed > 0 { " fail" } else { "" },
                t.failed,
                t.not_evaluated
            )),
        }
    }
    body.push_str("</table>");
    for f in &r.frameworks {
        body.push_str(&format!(
            "<h2>{}</h2><p>{} controls, <b class=fail>{} failing</b>. {} checks: {} passed, {} failed, {} not evaluated.</p>\
             <table><tr><th>Control</th><th>Section</th><th class=n>Pass</th><th class=n>Fail</th><th class=n>N/E</th><th>Status</th></tr>",
            esc(&f.framework),
            f.controls_total,
            f.controls_failing,
            f.passed + f.failed + f.not_evaluated,
            f.passed,
            f.failed,
            f.not_evaluated
        ));
        for c in &f.controls {
            body.push_str(&format!(
                "<tr><td><b>{}</b></td><td>{}</td><td class=n>{}</td><td class=n>{}</td><td class=n>{}</td><td><span class=\"badge {}\">{}</span></td></tr>",
                esc(&c.control),
                esc(&c.section),
                c.passed,
                c.failed,
                c.not_evaluated,
                c.status,
                c.status.replace('_', " ")
            ));
            if !c.failing.is_empty() {
                body.push_str("<tr class=detail><td></td><td colspan=5><ul>");
                for x in &c.failing {
                    body.push_str(&format!(
                        "<li><b>{}</b>: <code>{}</code> {} <span class=dim>({}, {} resource(s))</span></li>",
                        esc(&x.target),
                        esc(&x.rule),
                        esc(&x.description),
                        esc(&x.level),
                        x.resources
                    ));
                }
                body.push_str("</ul></td></tr>");
            }
        }
        body.push_str("</table>");
    }
    format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
<title>Compliance audit</title><style>\
:root{{--bg:#fff;--fg:#1b1f24;--dim:#5b6470;--line:#d9dee4;--fail:#b42318;--pass:#067647;--ne:#8a6100}}\
@media (prefers-color-scheme:dark){{:root{{--bg:#111418;--fg:#e6e9ed;--dim:#98a2ad;--line:#2b3138;--fail:#f97066;--pass:#47cd89;--ne:#fdb022}}}}\
body{{background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif;max-width:1100px;margin:0 auto;padding:24px 16px}}\
table{{border-collapse:collapse;width:100%;margin:8px 0 24px}}th,td{{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}}\
th{{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--dim)}}.n{{text-align:right}}.fail{{color:var(--fail)}}.dim{{color:var(--dim)}}\
.badge{{font-size:12px;font-weight:600;text-transform:uppercase}}.badge.fail{{color:var(--fail)}}.badge.pass{{color:var(--pass)}}.badge.not_evaluated{{color:var(--ne)}}\
tr.detail td{{border-bottom:1px solid var(--line);font-size:13px}}ul{{margin:0;padding-left:18px}}code{{font-size:12px}}\
</style></head><body><h1>Compliance audit</h1><p class=dim>Generated {} by kxn {}. A check is one rule on one target; a control fails when any target fails any of its rules. \
Not evaluated: the target has none of the objects the rule reads, or could not be scanned.</p>{body}</body></html>\n",
        esc(&r.generated_at),
        esc(&r.kxn_version)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::watch::Violation;

    fn pack() -> Vec<(String, RuleFile)> {
        let rf: RuleFile = kxn_rules::parse_string(
            r#"
[[rules]]
name = "fw"
description = "Firewall on"
level = 2
object = "o"
[[rules.conditions]]
property = "x"
condition = "EQUAL"
value = 1
[[rules.compliance]]
framework = "SOC2"
control = "CC6.6"
section = "Boundaries"

[[rules]]
name = "mfa"
description = "MFA on"
level = 3
object = "o"
[[rules.conditions]]
property = "x"
condition = "EQUAL"
value = 1
[[rules.compliance]]
framework = "SOC2"
control = "CC6.1"
section = "Logical access"
[[rules.compliance]]
framework = "NIS2"
control = "21.2.j"

[[rules]]
name = "backup"
description = "Backups"
level = 2
object = "b"
[[rules.conditions]]
property = "x"
condition = "EQUAL"
value = 1
[[rules.compliance]]
framework = "SOC2"
control = "A1.2"
"#,
        )
        .unwrap();
        vec![("pack".into(), rf)]
    }

    fn violation(rule: &str) -> Violation {
        Violation {
            rule: rule.into(),
            level_label: "ERROR".into(),
            ..Violation::default()
        }
    }

    fn summary(fail: &[&str], skipped: &[&str]) -> ScanSummary {
        ScanSummary {
            violations: fail.iter().map(|r| violation(r)).collect(),
            not_evaluated_rules: skipped.iter().map(|s| s.to_string()).collect(),
            failed: fail.len(),
            ..ScanSummary::default()
        }
    }

    fn targets() -> Vec<TargetResult> {
        vec![
            TargetResult {
                name: "web".into(),
                provider: "ssh".into(),
                files: pack(),
                summary: Some(summary(&["fw", "fw"], &["backup"])),
                error: None,
            },
            TargetResult {
                name: "db".into(),
                provider: "ssh".into(),
                files: pack(),
                summary: Some(summary(&[], &["backup"])),
                error: None,
            },
            TargetResult {
                name: "down".into(),
                provider: "ssh".into(),
                files: pack(),
                summary: None,
                error: Some("connection refused".into()),
            },
        ]
    }

    #[test]
    fn controls_across_targets() {
        let r = build(&targets(), &["soc2".into()], "now".into());
        let f = &r.frameworks[0];
        assert_eq!(f.framework, "SOC2");
        let ids: Vec<&str> = f.controls.iter().map(|c| c.control.as_str()).collect();
        assert_eq!(ids, ["A1.2", "CC6.1", "CC6.6"]);
        let cc66 = &f.controls[2];
        // web fails, db passes, the unreachable target is not evaluated.
        assert_eq!((cc66.passed, cc66.failed, cc66.not_evaluated), (1, 1, 1));
        assert_eq!(cc66.status, "fail");
        assert_eq!(cc66.failing.len(), 1);
        assert_eq!(cc66.failing[0].target, "web");
        assert_eq!(cc66.failing[0].resources, 2);
        assert_eq!(f.controls[1].status, "pass");
        // No target has the backup object.
        assert_eq!(f.controls[0].status, "not_evaluated");
        assert_eq!(f.controls_failing, 1);
        assert_eq!((f.passed, f.failed, f.not_evaluated), (3, 1, 5));
        assert_eq!(r.targets[2].error.as_deref(), Some("connection refused"));
    }

    #[test]
    fn framework_spellings_and_missing_framework() {
        let r = build(&targets(), &["nis-2".into(), "gdpr".into()], "now".into());
        assert_eq!(r.frameworks.len(), 1);
        assert_eq!(r.frameworks[0].framework, "NIS2");
        assert_eq!(r.frameworks[0].controls[0].control, "21.2.j");
    }

    #[test]
    fn renderers_carry_the_findings() {
        let r = build(&targets(), &["soc2".into()], "2026-12-13 10:00 UTC".into());
        let html = render_html(&r);
        assert!(
            html.contains("CC6.6")
                && html.contains("connection refused")
                && html.contains("<code>fw</code>")
        );
        let md = render_markdown(&r);
        assert!(md.contains("| CC6.6 | Boundaries | 1 | 1 | 1 | fail |"));
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(
            json["frameworks"][0]["controls"][2]["failing"][0]["rule"],
            "fw"
        );
        assert!(render_text(&r).contains("not scanned"));
    }

    #[test]
    fn html_is_escaped() {
        let mut t = targets();
        t[2].error = Some("<script>".into());
        assert!(!render_html(&build(&t, &["soc2".into()], "now".into())).contains("<script>"));
    }
}
