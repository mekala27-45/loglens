use crate::json::quoted;
use crate::model::{Analysis, Config};
use crate::timeutil::{format_epoch, format_time};

pub fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn window(analysis: &Analysis) -> String {
    match (analysis.first_seen, analysis.last_seen) {
        (Some(first), Some(last)) => format!("{} to {}", format_epoch(first), format_epoch(last)),
        _ => "no timestamps".to_string(),
    }
}

pub fn text_report(analysis: &Analysis, config: &Config) -> String {
    let mut out = String::new();
    out.push_str("loglens report\n");
    out.push_str(&format!(
        "entries {}  errors {}  fatal {}  templates {}  services {}  bursts {}  incidents {}\n",
        analysis.entries.len(),
        analysis.error_count(),
        analysis.fatal_count(),
        analysis.templates.len(),
        analysis.services.len(),
        analysis.bursts.len(),
        analysis.incidents.len()
    ));
    out.push_str(&format!("window {}\n", window(analysis)));
    out.push_str(&format!(
        "redactions {}  stack lines attached {}\n",
        analysis.redaction_count, analysis.stack_line_count
    ));
    out.push_str("\nservice error ranking\n");
    for rank in analysis.services.iter().take(config.top_n) {
        out.push_str(&format!(
            "  {:<16} score {:>8.1}  errors {}/{} ({:.1}%)  fatal {}  warn {}\n",
            rank.service,
            rank.score,
            rank.errors,
            rank.total,
            rank.error_rate * 100.0,
            rank.fatals,
            rank.warnings
        ));
    }
    out.push_str("\ntop templates\n");
    for template in analysis.templates.iter().take(config.top_n) {
        out.push_str(&format!(
            "  {:>5}  {:<5} {}  [{}]\n",
            template.count,
            template.max_severity.name(),
            template.template,
            template.services.join(",")
        ));
    }
    if !analysis.incidents.is_empty() {
        out.push_str("\nincident timeline\n");
        for incident in &analysis.incidents {
            out.push_str(&format!(
                "  {} to {}  {} errors, peak {} per bucket  {}\n",
                format_epoch(incident.start),
                format_time(incident.end),
                incident.total_errors,
                incident.peak_bucket_count,
                incident.title
            ));
        }
    }
    out
}

pub fn markdown_report(analysis: &Analysis, config: &Config) -> String {
    let mut out = String::new();
    out.push_str("# loglens report\n\n");
    out.push_str(&format!(
        "- Entries: {}\n- Errors: {} (fatal {})\n- Templates: {}\n- Services: {}\n- Bursts: {}\n- Incidents: {}\n- Window: {}\n- Redactions: {}\n- Stack lines attached: {}\n\n",
        analysis.entries.len(),
        analysis.error_count(),
        analysis.fatal_count(),
        analysis.templates.len(),
        analysis.services.len(),
        analysis.bursts.len(),
        analysis.incidents.len(),
        window(analysis),
        analysis.redaction_count,
        analysis.stack_line_count
    ));
    out.push_str("## Severity\n\n| Severity | Count |\n| --- | --- |\n");
    for (name, count) in &analysis.severity_counts {
        out.push_str(&format!("| {} | {} |\n", name, count));
    }
    out.push_str("\n## Category\n\n| Category | Count |\n| --- | --- |\n");
    for (name, count) in &analysis.category_counts {
        out.push_str(&format!("| {} | {} |\n", name, count));
    }
    out.push_str("\n## Service error ranking\n\n| Service | Score | Errors | Total | Error rate | Fatal | Warn | Top error template |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n");
    for rank in analysis.services.iter().take(config.top_n) {
        out.push_str(&format!(
            "| {} | {:.1} | {} | {} | {:.1}% | {} | {} | {} |\n",
            rank.service,
            rank.score,
            rank.errors,
            rank.total,
            rank.error_rate * 100.0,
            rank.fatals,
            rank.warnings,
            rank.top_template.replace('|', "\\|")
        ));
    }
    out.push_str("\n## Templates\n\n| Count | Errors | Max severity | Category | Services | Template |\n| --- | --- | --- | --- | --- | --- |\n");
    for template in analysis.templates.iter().take(config.top_n) {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            template.count,
            template.error_count,
            template.max_severity.name(),
            template.category.name(),
            template.services.join(", "),
            template.template.replace('|', "\\|")
        ));
    }
    if !analysis.bursts.is_empty() {
        out.push_str("\n## Bursts\n\n| Bucket | Scope | Count | Baseline median | Z score | Ratio |\n| --- | --- | --- | --- | --- | --- |\n");
        for burst in &analysis.bursts {
            out.push_str(&format!(
                "| {} | {} | {} | {:.1} | {:.1} | {:.1}x |\n",
                format_epoch(burst.bucket_start),
                burst.scope.replace('|', "\\|"),
                burst.count,
                burst.baseline_median,
                burst.z_score,
                burst.ratio
            ));
        }
    }
    if !analysis.incidents.is_empty() {
        out.push_str("\n## Incident timeline\n\n");
        for incident in &analysis.incidents {
            out.push_str(&format!(
                "- **{} to {}** {} errors, peak {} per bucket, services {}. {}\n",
                format_epoch(incident.start),
                format_time(incident.end),
                incident.total_errors,
                incident.peak_bucket_count,
                incident.services.join(", "),
                incident.title
            ));
        }
    }
    out
}

pub fn html_report(analysis: &Analysis, config: &Config) -> String {
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>loglens report</title>\n<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#14202b}table{border-collapse:collapse;margin:1rem 0}th,td{border:1px solid #c9d4dd;padding:.4rem .6rem;text-align:left}th{background:#eef3f7}</style>\n</head>\n<body>\n");
    out.push_str("<h1>loglens report</h1>\n");
    out.push_str(&format!(
        "<p>{} entries, {} errors ({} fatal), {} templates, {} incidents. Window {}. {} redactions.</p>\n",
        analysis.entries.len(),
        analysis.error_count(),
        analysis.fatal_count(),
        analysis.templates.len(),
        analysis.incidents.len(),
        escape_html(&window(analysis)),
        analysis.redaction_count
    ));
    out.push_str("<h2>Service error ranking</h2>\n<table><tr><th>Service</th><th>Score</th><th>Errors</th><th>Total</th><th>Error rate</th></tr>\n");
    for rank in analysis.services.iter().take(config.top_n) {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{:.1}</td><td>{}</td><td>{}</td><td>{:.1}%</td></tr>\n",
            escape_html(&rank.service),
            rank.score,
            rank.errors,
            rank.total,
            rank.error_rate * 100.0
        ));
    }
    out.push_str("</table>\n<h2>Templates</h2>\n<table><tr><th>Count</th><th>Errors</th><th>Severity</th><th>Template</th></tr>\n");
    for template in analysis.templates.iter().take(config.top_n) {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            template.count,
            template.error_count,
            template.max_severity.name(),
            escape_html(&template.template)
        ));
    }
    out.push_str("</table>\n");
    if !analysis.incidents.is_empty() {
        out.push_str("<h2>Incident timeline</h2>\n<ul>\n");
        for incident in &analysis.incidents {
            out.push_str(&format!(
                "<li>{} to {}: {} errors, peak {} per bucket. {}</li>\n",
                format_epoch(incident.start),
                format_time(incident.end),
                incident.total_errors,
                incident.peak_bucket_count,
                escape_html(&incident.title)
            ));
        }
        out.push_str("</ul>\n");
    }
    out.push_str("</body>\n</html>\n");
    out
}

pub fn json_report(analysis: &Analysis, config: &Config) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!(
        "  \"entries\": {},\n  \"errors\": {},\n  \"fatal\": {},\n  \"templates\": {},\n  \"services\": {},\n  \"bursts\": {},\n  \"incidents\": {},\n  \"redactions\": {},\n  \"stack_lines\": {},\n",
        analysis.entries.len(),
        analysis.error_count(),
        analysis.fatal_count(),
        analysis.templates.len(),
        analysis.services.len(),
        analysis.bursts.len(),
        analysis.incidents.len(),
        analysis.redaction_count,
        analysis.stack_line_count
    ));
    out.push_str(&format!(
        "  \"window_start\": {},\n  \"window_end\": {},\n",
        analysis.first_seen.map(|t| quoted(&format_epoch(t))).unwrap_or_else(|| "null".into()),
        analysis.last_seen.map(|t| quoted(&format_epoch(t))).unwrap_or_else(|| "null".into())
    ));
    let counts = |map: &std::collections::BTreeMap<String, usize>| {
        map.iter()
            .map(|(k, v)| format!("{}: {}", quoted(k), v))
            .collect::<Vec<_>>()
            .join(", ")
    };
    out.push_str(&format!("  \"severity_counts\": {{{}}},\n", counts(&analysis.severity_counts)));
    out.push_str(&format!("  \"category_counts\": {{{}}},\n", counts(&analysis.category_counts)));
    out.push_str(&format!("  \"format_counts\": {{{}}},\n", counts(&analysis.format_counts)));
    out.push_str("  \"service_ranking\": [");
    let ranks: Vec<String> = analysis
        .services
        .iter()
        .take(config.top_n)
        .map(|r| {
            format!(
                "{{\"service\": {}, \"score\": {:.2}, \"errors\": {}, \"total\": {}, \"error_rate\": {:.4}, \"fatal\": {}, \"warnings\": {}, \"top_template\": {}}}",
                quoted(&r.service),
                r.score,
                r.errors,
                r.total,
                r.error_rate,
                r.fatals,
                r.warnings,
                quoted(&r.top_template)
            )
        })
        .collect();
    out.push_str(&ranks.join(", "));
    out.push_str("],\n  \"template_clusters\": [");
    let templates: Vec<String> = analysis
        .templates
        .iter()
        .take(config.top_n)
        .map(|t| {
            format!(
                "{{\"template\": {}, \"count\": {}, \"errors\": {}, \"max_severity\": {}, \"category\": {}, \"services\": [{}], \"example\": {}}}",
                quoted(&t.template),
                t.count,
                t.error_count,
                quoted(t.max_severity.name()),
                quoted(t.category.name()),
                t.services.iter().map(|s| quoted(s)).collect::<Vec<_>>().join(", "),
                quoted(&t.example)
            )
        })
        .collect();
    out.push_str(&templates.join(", "));
    out.push_str("],\n  \"burst_list\": [");
    let bursts: Vec<String> = analysis
        .bursts
        .iter()
        .map(|b| {
            format!(
                "{{\"scope\": {}, \"bucket_start\": {}, \"count\": {}, \"baseline_median\": {:.2}, \"z_score\": {:.2}, \"ratio\": {:.2}}}",
                quoted(&b.scope),
                quoted(&format_epoch(b.bucket_start)),
                b.count,
                b.baseline_median,
                b.z_score,
                b.ratio
            )
        })
        .collect();
    out.push_str(&bursts.join(", "));
    out.push_str("],\n  \"incident_timeline\": [");
    let incidents: Vec<String> = analysis
        .incidents
        .iter()
        .map(|i| {
            format!(
                "{{\"start\": {}, \"end\": {}, \"total_errors\": {}, \"peak_bucket_count\": {}, \"max_severity\": {}, \"services\": [{}], \"templates\": [{}], \"title\": {}}}",
                quoted(&format_epoch(i.start)),
                quoted(&format_epoch(i.end)),
                i.total_errors,
                i.peak_bucket_count,
                quoted(i.max_severity.name()),
                i.services.iter().map(|s| quoted(s)).collect::<Vec<_>>().join(", "),
                i.templates.iter().map(|t| quoted(t)).collect::<Vec<_>>().join(", "),
                quoted(&i.title)
            )
        })
        .collect();
    out.push_str(&incidents.join(", "));
    out.push_str("]\n}\n");
    out
}
