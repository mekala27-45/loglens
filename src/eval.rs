use crate::analyze::analyze;
use crate::model::{Category, Config, LogFormat, Severity};
use crate::parse::parse_logs;
use crate::redact::redact;
use crate::sample::sample_logs;
use crate::template::mine_template;

struct Gate {
    name: &'static str,
    passed: bool,
    detail: String,
}

fn gate(name: &'static str, passed: bool, detail: String) -> Gate {
    Gate { name, passed, detail }
}

pub fn run_eval() -> (String, bool) {
    let config = Config::default();
    let mut gates: Vec<Gate> = Vec::new();

    // 1. Plain parsing with timestamp, level, service, fields.
    let parsed = parse_logs(
        "2026-12-22T10:00:00Z ERROR api request failed status=502 duration_ms=910\n",
        &config,
    )
    .unwrap();
    let e = &parsed.entries[0];
    gates.push(gate(
        "plain parse exact",
        e.format == LogFormat::Plain
            && e.severity == Severity::Error
            && e.service == "api"
            && e.timestamp == crate::timeutil::parse_iso("2026-12-22T10:00:00Z")
            && e.fields.get("status").map(|s| s.as_str()) == Some("502"),
        format!("{} {} {}", e.severity.name(), e.service, e.message),
    ));

    // 2. JSON parsing with numeric pino level.
    let parsed = parse_logs(
        "{\"ts\":\"2026-12-22T10:01:00Z\",\"level\":50,\"service\":\"billing\",\"msg\":\"charge failed\"}\n",
        &config,
    )
    .unwrap();
    let e = &parsed.entries[0];
    gates.push(gate(
        "json numeric level",
        e.format == LogFormat::Json && e.severity == Severity::Error && e.service == "billing",
        format!("{} {}", e.severity.name(), e.service),
    ));

    // 3. Syslog priority and RFC 5424 forms.
    let parsed = parse_logs(
        "<131>Dec 22 10:02:00 host1 worker[42]: job failed badly\n<134>1 2026-12-22T10:03:00Z host1 api 123 - - request completed\n",
        &config,
    )
    .unwrap();
    gates.push(gate(
        "syslog both forms",
        parsed.entries.len() == 2
            && parsed.entries[0].severity == Severity::Error
            && parsed.entries[0].service == "worker"
            && parsed.entries[1].severity == Severity::Info
            && parsed.entries[1].service == "api"
            && parsed.entries.iter().all(|e| e.format == LogFormat::Syslog),
        format!(
            "{} {}",
            parsed.entries[0].severity.name(),
            parsed.entries[1].severity.name()
        ),
    ));

    // 4. Severity inference when no level is present.
    let parsed = parse_logs(
        "database connection refused by host\nretrying payment after throttle\nservice started cleanly\n",
        &config,
    )
    .unwrap();
    gates.push(gate(
        "severity inference",
        parsed.entries[0].severity == Severity::Error
            && parsed.entries[1].severity == Severity::Warn
            && parsed.entries[2].severity == Severity::Info,
        parsed
            .entries
            .iter()
            .map(|e| e.severity.name())
            .collect::<Vec<_>>()
            .join(","),
    ));

    // 5. Category classification labeled set.
    let labeled: Vec<(&str, Category)> = vec![
        ("database query timed out on payments table", Category::Database),
        ("tls handshake failed with upstream", Category::Network),
        ("login failed token expired for user", Category::Auth),
        ("payment charge declined invoice open", Category::Payment),
        ("cache eviction storm on redis", Category::Cache),
        ("consumer lag growing on kafka topic", Category::Queue),
        ("disk full on volume data", Category::Resource),
        ("deploy rollout finished version 42", Category::Deployment),
    ];
    let correct = labeled
        .iter()
        .filter(|(msg, want)| crate::classify::classify_category(msg, "svc") == *want)
        .count();
    gates.push(gate(
        "category labels exact",
        correct == labeled.len(),
        format!("{}/{}", correct, labeled.len()),
    ));

    // 6. Redaction removes every planted secret, keeps the sentence.
    let (clean, n) = redact(
        "login user=priya@example.com password=hunter2 token=abc123 ip=203.0.113.9 card=4242 4242 4242 4242 auth Bearer xyz987",
    );
    let leaked = ["priya@example.com", "hunter2", "abc123", "203.0.113.9", "4242", "xyz987"]
        .iter()
        .filter(|s| clean.contains(**s))
        .count();
    gates.push(gate(
        "redaction complete",
        leaked == 0 && n >= 6 && clean.contains("login"),
        format!("{} redactions, {} leaks", n, leaked),
    ));

    // 7. Template mining clusters variable values together.
    let t1 = mine_template("request completed path=/orders/1042 status=200 duration_ms=41");
    let t2 = mine_template("request completed path=/orders/9871 status=200 duration_ms=87");
    gates.push(gate(
        "template mining exact",
        t1 == t2 && t1 == "request completed path=/orders/<*> status=200 duration_ms=<*>",
        t1.clone(),
    ));

    // 8. Near identical templates merge through similarity.
    let text = "2026-12-22T10:00:00Z ERROR api database query timed out table=payments\n\
                2026-12-22T10:01:00Z ERROR api database query timed out table=orders\n\
                2026-12-22T10:02:00Z ERROR api database query timed out table=users\n";
    let analysis = analyze(text, &config).unwrap();
    gates.push(gate(
        "template cluster merge",
        analysis.templates.len() == 1 && analysis.templates[0].count == 3,
        format!("{} clusters", analysis.templates.len()),
    ));

    // 9. Sample burst lands in the planted window, billing ranks first.
    let analysis = analyze(&sample_logs(), &config).unwrap();
    let burst_start = crate::timeutil::parse_iso("2026-12-22T10:30:00Z").unwrap();
    let burst_end = crate::timeutil::parse_iso("2026-12-22T10:33:00Z").unwrap();
    let burst_in_window = analysis
        .bursts
        .iter()
        .filter(|b| b.scope == "all errors")
        .all(|b| b.bucket_start >= burst_start && b.bucket_start < burst_end)
        && analysis.bursts.iter().any(|b| b.scope == "all errors");
    gates.push(gate(
        "planted burst window exact",
        burst_in_window,
        format!("{} bursts", analysis.bursts.len()),
    ));
    gates.push(gate(
        "service ranking exact",
        analysis.services.first().map(|s| s.service.as_str()) == Some("billing"),
        analysis
            .services
            .iter()
            .map(|s| s.service.clone())
            .collect::<Vec<_>>()
            .join(","),
    ));

    // 10. Incident timeline covers the planted window once.
    let incident_ok = analysis.incidents.len() == 1
        && analysis.incidents[0].start == burst_start
        && analysis.incidents[0].end == burst_end
        && analysis.incidents[0].max_severity == Severity::Fatal
        && analysis.incidents[0].services.contains(&"billing".to_string());
    gates.push(gate(
        "incident timeline exact",
        incident_ok,
        format!(
            "{} incidents, first {}..{}",
            analysis.incidents.len(),
            analysis.incidents.first().map(|i| i.start).unwrap_or(0),
            analysis.incidents.first().map(|i| i.end).unwrap_or(0)
        ),
    ));

    // 11. No secret from the sample reaches any export surface.
    let exports = format!(
        "{}{}{}",
        crate::report::markdown_report(&analysis, &config),
        crate::report::html_report(&analysis, &config),
        crate::report::json_report(&analysis, &config)
    );
    let leaked = ["priya.sharma", "hunter2secret", "tok_live", "4242 4242", "bob@example"]
        .iter()
        .filter(|s| exports.contains(**s))
        .count();
    gates.push(gate(
        "exports carry no secrets",
        leaked == 0 && analysis.redaction_count >= 5,
        format!("{} redactions, {} leaks", analysis.redaction_count, leaked),
    ));

    // 12. Stack lines attach, not count as entries.
    let parsed = parse_logs(
        "2026-12-22T10:00:00Z ERROR billing charge failed\n    at charge (pay.rs:9)\n    Caused by: gateway timeout\n2026-12-22T10:01:00Z INFO api request completed\n",
        &config,
    )
    .unwrap();
    gates.push(gate(
        "stack trace attachment",
        parsed.entries.len() == 2 && parsed.entries[0].stack_lines.len() == 2,
        format!("{} entries", parsed.entries.len()),
    ));

    // 13. Refusals list every problem.
    let bad = parse_logs("{\"level\":\"error\",\"msg\":}\n{\"no_message\":true}\n", &config);
    let problems = bad.err().unwrap_or_default();
    gates.push(gate(
        "invalid json refusal",
        problems.len() == 2,
        format!("{} problems", problems.len()),
    ));
    let empty = parse_logs("  \n\n", &config);
    gates.push(gate(
        "empty input refusal",
        empty.is_err(),
        "refused".to_string(),
    ));
    let bad_config = Config { bucket_seconds: 0, burst_min_count: 1, ..Config::default() };
    gates.push(gate(
        "invalid config refusal",
        bad_config.validate().len() == 2,
        format!("{} problems", bad_config.validate().len()),
    ));

    // 14. Steady volume does not burst.
    let mut steady = String::new();
    for minute in 0..30 {
        for i in 0..8 {
            steady.push_str(&format!(
                "2026-12-22T10:{:02}:{:02}Z ERROR api upstream request failed status=502\n",
                minute,
                i * 7
            ));
        }
    }
    let steady_analysis = analyze(&steady, &config).unwrap();
    gates.push(gate(
        "steady volume no burst",
        steady_analysis.bursts.iter().all(|b| b.scope != "all errors")
            && steady_analysis.incidents.is_empty(),
        format!("{} bursts", steady_analysis.bursts.len()),
    ));

    let passed = gates.iter().filter(|g| g.passed).count();
    let mut out = String::new();
    for g in &gates {
        out.push_str(&format!(
            "{} {} ({})\n",
            if g.passed { "PASS" } else { "FAIL" },
            g.name,
            g.detail
        ));
    }
    out.push_str(&format!("eval {}/{} gates passed\n", passed, gates.len()));
    (out, passed == gates.len())
}
