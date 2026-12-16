//! `kxn paths --output text`.

use std::fmt::Write;

use crate::{step_text, Report};

/// The report for a terminal: one block per path, worst first.
pub fn render_text(report: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Attack paths | aws account {} | region {}",
        if report.account_id.is_empty() {
            "?"
        } else {
            &report.account_id
        },
        report.region
    );
    let _ = writeln!(
        out,
        "{} node(s), {} edge(s), {} path(s)\n",
        report.nodes.len(),
        report.edges.len(),
        report.summary.paths
    );
    for p in &report.paths {
        let _ = writeln!(
            out,
            "[{}] {}  {}{}",
            p.severity.as_str().to_uppercase(),
            p.outcome.as_str(),
            p.id,
            if p.conditional { "  (conditional)" } else { "" }
        );
        let _ = writeln!(out, "  {}", p.title);
        for (i, s) in p.steps.iter().enumerate() {
            let _ = writeln!(out, "    {}. {}", i + 1, step_text(report, s));
            let _ = writeln!(
                out,
                "       {}{}",
                s.detail,
                if s.conditional {
                    " [condition assumed]"
                } else {
                    ""
                }
            );
        }
        let _ = writeln!(out, "  fix: {}\n", p.remediation);
    }
    if report.paths.is_empty() {
        let _ = writeln!(out, "No attack path found.\n");
    }
    let by: Vec<String> = report
        .summary
        .by_outcome
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    let _ = writeln!(out, "Summary: {}", by.join(" "));
    if !report.gaps.is_empty() {
        let _ = writeln!(out, "\nNot fully read ({}):", report.gaps.len());
        for g in &report.gaps {
            let _ = writeln!(out, "  - {g}");
        }
    }
    out
}
