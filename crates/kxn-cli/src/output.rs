//! Output formatters for scan results: text, json, csv, toml, html, minimal (colorized).

use crate::commands::watch::ScanSummary;
use serde_json::Value;

pub fn format_output(summary: &ScanSummary, format: &str, uri: &str) -> String {
    match format {
        "json" => format_json(summary, uri),
        "csv" => format_csv(summary),
        "toml" => format_toml(summary, uri),
        "html" => format_html(summary, uri),
        "minimal" => format_minimal(summary, uri),
        "quiet" => format_quiet(summary, uri),
        "compact" => format_compact(summary, uri),
        "ia" | "ai" => format_ia(summary),
        _ => format_text(summary),
    }
}

use crate::table::{self, RESET, BOLD, DIM, GREEN, RED};

fn level_label(level: u8) -> &'static str {
    table::level_label(level)
}

fn level_color(level: u8) -> &'static str {
    table::level_color(level)
}

// ── Text (default, same as before) ──────────────────────────────────────────

fn format_text(summary: &ScanSummary) -> String {
    let mut out = String::new();

    // Summary line. "ALL PASSED" on an empty run is the failure mode this
    // whole three-verdict design exists to prevent: a target whose collection
    // failed evaluates nothing, and reporting that as a clean scan is worse
    // than reporting an error.
    let status = if summary.total == 0 {
        format!("{RED}{BOLD}NOTHING EVALUATED{RESET}")
    } else if summary.failed == 0 {
        format!("{GREEN}{BOLD}ALL PASSED{RESET}")
    } else {
        format!("{RED}{BOLD}{} violations{RESET}", summary.failed)
    };
    let skipped = if summary.not_evaluated > 0 {
        format!(
            " {DIM}|{RESET} {} not evaluated",
            summary.not_evaluated
        )
    } else {
        String::new()
    };
    out.push_str(&format!(
        "\n{BOLD}{}{RESET} {DIM}|{RESET} {}/{} passed{} {DIM}|{RESET} {} {DIM}|{RESET} {}ms\n\n",
        summary.target, summary.passed, summary.total, skipped, status, summary.duration_ms
    ));

    if summary.violations.is_empty() {
        return out;
    }

    // Table header
    out.push_str(&format!(
        "{BOLD}{:>4}  {:5}  {:36}  {:20}  {:30}{RESET}\n",
        "#", "Level", "Rule", "Resource", "Message"
    ));
    out.push_str(&format!(
        "{DIM}{}  {}  {}  {}  {}{RESET}\n",
        "─".repeat(4), "─".repeat(5), "─".repeat(36), "─".repeat(20), "─".repeat(30)
    ));

    for (i, v) in summary.violations.iter().enumerate() {
        let lc = level_color(v.level);
        let ll = level_label(v.level);
        let resource = resource_name(&v.object_content, &v.object_type);
        let msg = v.messages.first().map(|s| s.as_str()).unwrap_or("");
        let rule_trunc = if v.rule.len() > 36 { &v.rule[..33] } else { &v.rule };
        let res_trunc = if resource.len() > 20 { format!("{}...", &resource[..17]) } else { resource.clone() };
        let msg_trunc = if msg.len() > 30 { format!("{}...", &msg[..27]) } else { msg.to_string() };
        out.push_str(&format!(
            "{DIM}{:>4}{RESET}  {lc}{:5}{RESET}  {BOLD}{:36}{RESET}  {DIM}{:20}{RESET}  {DIM}{:30}{RESET}\n",
            i + 1, ll, rule_trunc, res_trunc, msg_trunc
        ));
    }
    out.push('\n');
    out
}

// ── JSON ────────────────────────────────────────────────────────────────────

fn format_json(summary: &ScanSummary, uri: &str) -> String {
    let out = serde_json::json!({
        "target": uri,
        "provider": summary.provider,
        "total": summary.total,
        "passed": summary.passed,
        "failed": summary.failed,
        "by_level": {
            "info": summary.by_level[0],
            "warning": summary.by_level[1],
            "error": summary.by_level[2],
            "fatal": summary.by_level[3],
        },
        "duration_ms": summary.duration_ms,
        "violations": summary.violations,
    });
    serde_json::to_string_pretty(&out).unwrap_or_default()
}

// ── CSV ─────────────────────────────────────────────────────────────────────

fn format_csv(summary: &ScanSummary) -> String {
    let mut out = String::from("level,rule,description,compliance,object_type,resource,message\n");
    for v in &summary.violations {
        let compliance: String = v
            .compliance
            .iter()
            .map(|c| format!("{} {}", c.framework, c.control))
            .collect::<Vec<_>>()
            .join("; ");
        let resource = resource_name(&v.object_content, &v.object_type);
        let message = v.messages.join(" | ");
        out.push_str(&format!(
            "{},{},{},{},{},{},{}\n",
            csv_escape(level_label(v.level)),
            csv_escape(&v.rule),
            csv_escape(&v.description),
            csv_escape(&compliance),
            csv_escape(&v.object_type),
            csv_escape(&resource),
            csv_escape(&message),
        ));
    }
    out
}

// ── TOML ────────────────────────────────────────────────────────────────────

fn format_toml(summary: &ScanSummary, uri: &str) -> String {
    let mut out = format!(
        "[summary]\ntarget = \"{}\"\nprovider = \"{}\"\ntotal = {}\npassed = {}\nfailed = {}\nduration_ms = {}\n\n",
        uri, summary.provider, summary.total, summary.passed, summary.failed, summary.duration_ms
    );
    for v in &summary.violations {
        out.push_str("[[violations]]\n");
        out.push_str(&format!("rule = \"{}\"\n", v.rule));
        out.push_str(&format!("level = \"{}\"\n", level_label(v.level)));
        out.push_str(&format!("description = \"{}\"\n", v.description.replace('"', "'")));
        let resource = resource_name(&v.object_content, &v.object_type);
        if !resource.is_empty() {
            out.push_str(&format!("resource = \"{}\"\n", resource));
        }
        if !v.compliance.is_empty() {
            let refs: Vec<String> = v
                .compliance
                .iter()
                .map(|c| format!("\"{} {}\"", c.framework, c.control))
                .collect();
            out.push_str(&format!("compliance = [{}]\n", refs.join(", ")));
        }
        if !v.messages.is_empty() {
            out.push_str(&format!("message = \"{}\"\n", v.messages.join(" | ").replace('"', "'")));
        }
        out.push('\n');
    }
    out
}

// ── Minimal (colorized) ────────────────────────────────────────────────────

fn format_minimal(summary: &ScanSummary, uri: &str) -> String {
    let mut out = String::new();

    // Header
    let status_color = if summary.failed == 0 { GREEN } else { RED };
    out.push_str(&format!(
        "{BOLD}{}{RESET} {DIM}|{RESET} {}{}/{}{RESET} {DIM}|{RESET} {}ms\n",
        uri,
        status_color,
        summary.passed,
        summary.total,
        summary.duration_ms,
    ));

    if summary.failed == 0 {
        out.push_str(&format!("{GREEN}{BOLD}  ALL PASSED{RESET}\n"));
        return out;
    }

    // Level summary bar
    let (info, warn, err, fatal) = (
        summary.by_level[0],
        summary.by_level[1],
        summary.by_level[2],
        summary.by_level[3],
    );
    if fatal > 0 {
        out.push_str(&format!("  \x1b[35m{fatal} fatal{RESET}"));
    }
    if err > 0 {
        out.push_str(&format!("  {RED}{err} error{RESET}"));
    }
    if warn > 0 {
        out.push_str(&format!("  \x1b[33m{warn} warn{RESET}"));
    }
    if info > 0 {
        out.push_str(&format!("  \x1b[36m{info} info{RESET}"));
    }
    out.push('\n');

    // Violations grouped by level (fatal first)
    let mut sorted = summary.violations.clone();
    sorted.sort_by_key(|v| std::cmp::Reverse(v.level));

    for v in &sorted {
        let color = level_color(v.level);
        let resource = resource_name(&v.object_content, &v.object_type);
        let resource_str = if resource.is_empty() {
            String::new()
        } else {
            format!(" {DIM}({resource}){RESET}")
        };
        out.push_str(&format!(
            "  {color}{:5}{RESET} {BOLD}{}{RESET}{}\n",
            level_label(v.level),
            v.rule,
            resource_str,
        ));
    }

    out
}

// ── HTML ────────────────────────────────────────────────────────────────────

fn format_html(summary: &ScanSummary, uri: &str) -> String {
    let status_class = if summary.failed == 0 { "pass" } else { "fail" };
    let (info, warn, err, fatal) = (
        summary.by_level[0],
        summary.by_level[1],
        summary.by_level[2],
        summary.by_level[3],
    );

    let mut rows = String::new();
    for v in &summary.violations {
        let lvl = level_label(v.level);
        let lvl_class = match v.level {
            0 => "info", 1 => "warn", 2 => "error", _ => "fatal",
        };
        let compliance: String = v
            .compliance
            .iter()
            .map(|c| format!("<span class=\"badge\">{} {}</span>", html_escape(&c.framework), html_escape(&c.control)))
            .collect::<Vec<_>>()
            .join(" ");
        let resource = resource_name(&v.object_content, &v.object_type);
        let message = v.messages.join(" | ");
        rows.push_str(&format!(
            "    <tr class=\"{lvl_class}\"><td><span class=\"level {lvl_class}\">{lvl}</span></td><td>{}</td><td>{}</td><td>{compliance}</td><td>{}</td><td class=\"msg\">{}</td></tr>\n",
            html_escape(&v.rule),
            html_escape(&v.description),
            html_escape(&resource),
            html_escape(&message),
        ));
    }

    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>kxn scan — {target}</title>
<style>
:root {{ --bg:#0d1117; --fg:#c9d1d9; --border:#30363d; --card:#161b22; --info:#58a6ff; --warn:#d29922; --error:#f85149; --fatal:#bc8cff; --pass:#3fb950; }}
* {{ margin:0; padding:0; box-sizing:border-box; }}
body {{ font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif; background:var(--bg); color:var(--fg); padding:2rem; }}
h1 {{ font-size:1.5rem; margin-bottom:.5rem; }}
.summary {{ display:flex; gap:1.5rem; margin:1rem 0; flex-wrap:wrap; }}
.stat {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:1rem 1.5rem; }}
.stat .val {{ font-size:1.8rem; font-weight:700; }}
.stat .lbl {{ font-size:.85rem; opacity:.7; }}
.stat.fail .val {{ color:var(--error); }}
.stat.pass .val {{ color:var(--pass); }}
.levels {{ display:flex; gap:.75rem; margin:1rem 0; }}
.levels span {{ padding:.25rem .75rem; border-radius:4px; font-size:.85rem; font-weight:600; }}
.levels .fatal {{ background:rgba(188,140,255,.15); color:var(--fatal); }}
.levels .error {{ background:rgba(248,81,73,.15); color:var(--error); }}
.levels .warn {{ background:rgba(210,153,34,.15); color:var(--warn); }}
.levels .info {{ background:rgba(88,166,255,.15); color:var(--info); }}
table {{ width:100%; border-collapse:collapse; margin-top:1.5rem; font-size:.9rem; }}
th {{ text-align:left; padding:.6rem .8rem; border-bottom:2px solid var(--border); font-weight:600; }}
td {{ padding:.5rem .8rem; border-bottom:1px solid var(--border); vertical-align:top; }}
tr:hover {{ background:var(--card); }}
.level {{ display:inline-block; padding:.15rem .5rem; border-radius:3px; font-size:.75rem; font-weight:700; text-transform:uppercase; }}
.level.fatal {{ background:rgba(188,140,255,.2); color:var(--fatal); }}
.level.error {{ background:rgba(248,81,73,.2); color:var(--error); }}
.level.warn {{ background:rgba(210,153,34,.2); color:var(--warn); }}
.level.info {{ background:rgba(88,166,255,.2); color:var(--info); }}
.badge {{ display:inline-block; padding:.1rem .4rem; border-radius:3px; font-size:.75rem; background:var(--card); border:1px solid var(--border); margin:.1rem; }}
.msg {{ font-family:monospace; font-size:.8rem; opacity:.8; max-width:400px; word-break:break-all; }}
footer {{ margin-top:2rem; font-size:.8rem; opacity:.5; }}
</style>
</head>
<body>
<h1>kxn scan &mdash; {target}</h1>
<p>Provider: {provider} &bull; {duration}ms</p>

<div class="summary">
  <div class="stat {status_class}"><div class="val">{passed}/{total}</div><div class="lbl">passed</div></div>
  <div class="stat fail"><div class="val">{failed}</div><div class="lbl">violations</div></div>
</div>

<div class="levels">
  {level_badges}
</div>

<table>
<thead><tr><th>Level</th><th>Rule</th><th>Description</th><th>Compliance</th><th>Resource</th><th>Message</th></tr></thead>
<tbody>
{rows}</tbody>
</table>

<footer>Generated by kxn v{version} &mdash; {timestamp}</footer>
</body>
</html>"#,
        target = html_escape(uri),
        provider = html_escape(&summary.provider),
        duration = summary.duration_ms,
        status_class = status_class,
        passed = summary.passed,
        total = summary.total,
        failed = summary.failed,
        level_badges = {
            let mut b = String::new();
            if fatal > 0 { b.push_str(&format!("<span class=\"fatal\">{fatal} fatal</span>")); }
            if err > 0 { b.push_str(&format!("<span class=\"error\">{err} error</span>")); }
            if warn > 0 { b.push_str(&format!("<span class=\"warn\">{warn} warn</span>")); }
            if info > 0 { b.push_str(&format!("<span class=\"info\">{info} info</span>")); }
            b
        },
        rows = rows,
        version = crate::VERSION,
        timestamp = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC"),
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

// ── IA (ultra-compact, ~5-10 tokens, for AI agent feeding) ─────────────────
// Format: "PASS" or "FAIL:F2E10W5" (F=fatal, E=error, W=warn counts)
fn format_ia(summary: &ScanSummary) -> String {
    if summary.failed == 0 {
        return "PASS\n".to_string();
    }
    let (f, e, w) = (summary.by_level[3], summary.by_level[2], summary.by_level[1]);
    let mut s = String::from("FAIL:");
    if f > 0 { s.push_str(&format!("F{}", f)); }
    if e > 0 { s.push_str(&format!("E{}", e)); }
    if w > 0 { s.push_str(&format!("W{}", w)); }
    s.push('\n');
    s
}

// ── Quiet (1 line, ~20 tokens — for LLMs and CI pipelines) ─────────────────

fn format_quiet(summary: &ScanSummary, uri: &str) -> String {
    if summary.failed == 0 {
        format!("{} PASS {}/{} {}ms\n", uri, summary.passed, summary.total, summary.duration_ms)
    } else {
        let (fatal, err, warn) = (summary.by_level[3], summary.by_level[2], summary.by_level[1]);
        let mut parts = Vec::new();
        if fatal > 0 { parts.push(format!("{}F", fatal)); }
        if err > 0 { parts.push(format!("{}E", err)); }
        if warn > 0 { parts.push(format!("{}W", warn)); }
        format!("{} FAIL {}/{} [{}] {}ms\n", uri, summary.passed, summary.total, parts.join(" "), summary.duration_ms)
    }
}

// ── Compact (~100 tokens — rules only, no details, for LLM context) ───────

fn format_compact(summary: &ScanSummary, uri: &str) -> String {
    let mut out = String::new();

    if summary.failed == 0 {
        out.push_str(&format!("{} PASS {}/{} {}ms\n", uri, summary.passed, summary.total, summary.duration_ms));
        return out;
    }

    let (fatal, err, warn) = (summary.by_level[3], summary.by_level[2], summary.by_level[1]);
    let mut level_parts = Vec::new();
    if fatal > 0 { level_parts.push(format!("{}F", fatal)); }
    if err > 0 { level_parts.push(format!("{}E", err)); }
    if warn > 0 { level_parts.push(format!("{}W", warn)); }
    out.push_str(&format!("{} FAIL {}/{} [{}] {}ms\n", uri, summary.passed, summary.total, level_parts.join(" "), summary.duration_ms));

    // Deduplicated rule names with count, sorted by level desc
    let mut rule_counts: std::collections::BTreeMap<String, (u8, usize)> = std::collections::BTreeMap::new();
    for v in &summary.violations {
        let entry = rule_counts.entry(v.rule.clone()).or_insert((v.level, 0));
        entry.1 += 1;
    }
    let mut rules: Vec<_> = rule_counts.into_iter().collect();
    rules.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(b.1.1.cmp(&a.1.1)));

    for (i, (rule, (level, count))) in rules.iter().enumerate() {
        let ll = match level { 0 => "I", 1 => "W", 2 => "E", _ => "F" };
        if *count > 1 {
            out.push_str(&format!("  {:>3} {} {} (x{})\n", i + 1, ll, rule, count));
        } else {
            out.push_str(&format!("  {:>3} {} {}\n", i + 1, ll, rule));
        }
    }
    out
}

// ── Helpers ─────────────────────────────────────────────────────────────────

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn resource_name(content: &Value, object_type: &str) -> String {
    // A resource of a Pulumi program is known by its logical name there.
    if let Some(s) = content.pointer("/_pulumi/name").and_then(|v| v.as_str()) {
        return s.to_string();
    }
    // Try common name fields
    for key in ["name", "id", "url", "host", "cve_id"] {
        if let Some(s) = content.get(key).and_then(|v| v.as_str()) {
            return s.to_string();
        }
    }
    // Fallback to object type (e.g., "sshd_config", "packages")
    if !object_type.is_empty() {
        return object_type.to_string();
    }
    String::new()
}

#[cfg(test)]
mod summary_line_tests {
    use super::*;

    fn summary(total: usize, passed: usize, not_evaluated: usize) -> ScanSummary {
        ScanSummary {
            target: "t".into(),
            provider: "kubernetes".into(),
            total,
            passed,
            failed: total - passed,
            not_evaluated,
            ..Default::default()
        }
    }

    /// A target whose collection failed evaluates nothing. Calling that "all
    /// passed" is the exact failure the three-verdict engine exists to avoid,
    /// and a pipeline reading the summary would deploy on it.
    #[test]
    fn an_empty_run_is_not_a_clean_run() {
        let out = format_text(&summary(0, 0, 49));
        assert!(out.contains("NOTHING EVALUATED"), "{out}");
        assert!(!out.contains("ALL PASSED"), "{out}");
        assert!(out.contains("49 not evaluated"), "{out}");
    }

    #[test]
    fn a_real_clean_run_still_reads_as_one() {
        let out = format_text(&summary(12, 12, 0));
        assert!(out.contains("ALL PASSED"), "{out}");
        assert!(!out.contains("not evaluated"), "{out}");
    }
}
