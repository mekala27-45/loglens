use loglens::analyze::analyze;
use loglens::model::{Category, Config, LogFormat, Severity};
use loglens::parse::parse_logs;
use loglens::redact::redact;
use loglens::report::{html_report, json_report, markdown_report};
use loglens::sample::sample_logs;
use loglens::template::mine_template;

#[test]
fn plain_variants_parse() {
    let config = Config::default();
    let text = "[2026-12-22T10:00:00Z] [ERROR] [api] request failed status=502\n\
                2026-12-22 10:01:00,250 WARN worker-1 job retry scheduled\n\
                billing: payment charge declined\n";
    let parsed = parse_logs(text, &config).unwrap();
    assert_eq!(parsed.entries.len(), 3);
    assert_eq!(parsed.entries[0].service, "api");
    assert_eq!(parsed.entries[0].severity, Severity::Error);
    assert_eq!(parsed.entries[1].service, "worker-1");
    assert_eq!(parsed.entries[1].severity, Severity::Warn);
    assert_eq!(parsed.entries[2].service, "billing");
    assert_eq!(parsed.entries[2].category, Category::Payment);
}

#[test]
fn json_aliases_and_epoch() {
    let config = Config::default();
    let text = "{\"@timestamp\":1797933600,\"severity\":\"warning\",\"logger\":\"auth\",\"message\":\"login failed\",\"user_id\":42}\n";
    let parsed = parse_logs(text, &config).unwrap();
    let e = &parsed.entries[0];
    assert_eq!(e.format, LogFormat::Json);
    assert_eq!(e.severity, Severity::Warn);
    assert_eq!(e.service, "auth");
    assert_eq!(e.fields.get("user_id").map(|s| s.as_str()), Some("42"));
    assert!(e.timestamp.is_some());
}

#[test]
fn syslog_year_and_priority() {
    let config = Config { syslog_year: 2025, ..Config::default() };
    let parsed = parse_logs("<35>Dec 22 10:00:00 host1 db[9]: deadlock detected\n", &config).unwrap();
    let e = &parsed.entries[0];
    assert_eq!(e.severity, Severity::Error);
    assert_eq!(e.service, "db");
    assert_eq!(
        e.timestamp,
        loglens::timeutil::parse_iso("2025-12-22T10:00:00Z")
    );
}

#[test]
fn redaction_idempotent_and_complete() {
    let (clean, n) = redact(
        "user=a@b.co password=x token=y Bearer zzz ip=10.0.0.9 id=123-45-6789 key=AKIA1234567890ABCDEF",
    );
    assert!(n >= 6, "{} redactions in {}", n, clean);
    for secret in ["a@b.co", "password=x", "token=y", "zzz", "10.0.0.9", "123-45-6789", "AKIA"] {
        assert!(!clean.contains(secret), "{} leaked in {}", secret, clean);
    }
    let (again, n2) = redact(&clean);
    assert_eq!(again, clean);
    assert_eq!(n2, 0);
}

#[test]
fn template_masking_idempotent() {
    let template = mine_template("request path=/orders/42 status=200 duration_ms=9 user=usr_9182");
    assert_eq!(mine_template(&template), template);
    assert!(template.contains("status=200"));
}

#[test]
fn sample_analysis_shape() {
    let config = Config::default();
    let analysis = analyze(&sample_logs(), &config).unwrap();
    assert_eq!(analysis.entries.len(), 710);
    assert_eq!(analysis.error_count(), 94);
    assert_eq!(analysis.fatal_count(), 3);
    assert_eq!(analysis.incidents.len(), 1);
    assert_eq!(analysis.services[0].service, "billing");
    let severity_total: usize = analysis.severity_counts.values().sum();
    assert_eq!(severity_total, analysis.entries.len());
}

#[test]
fn exports_escape_and_parse() {
    let config = Config::default();
    let text = "2026-12-22T10:00:00Z ERROR api request <script>alert(1)</script> failed\n";
    let analysis = analyze(text, &config).unwrap();
    let html = html_report(&analysis, &config);
    assert!(!html.contains("<script>alert"));
    assert!(html.contains("&lt;"));
    let json = json_report(&analysis, &config);
    assert!(loglens::json::parse(&json).is_ok());
    let md = markdown_report(&analysis, &config);
    assert!(md.contains("loglens report"));
}

#[test]
fn refusal_lists_all_problems() {
    let config = Config::default();
    let err = parse_logs("{\"bad\":}\n{\"also_bad\":}\n", &config).err().unwrap();
    assert_eq!(err.len(), 2);
    let err = parse_logs("binary\0content\n", &config).err().unwrap();
    assert!(err.iter().any(|p| p.contains("binary")));
}

#[test]
fn burst_gates_hold_on_flat_baseline() {
    let config = Config::default();
    let mut text = String::new();
    for minute in 0..20 {
        text.push_str(&format!(
            "2026-12-22T10:{:02}:00Z ERROR api upstream request failed status=502\n",
            minute
        ));
    }
    for i in 0..12 {
        text.push_str(&format!(
            "2026-12-22T10:25:{:02}Z ERROR api upstream request failed status=502\n",
            i * 4
        ));
    }
    let analysis = analyze(&text, &config).unwrap();
    assert!(analysis
        .bursts
        .iter()
        .any(|b| b.scope == "all errors" && b.count == 12));
    assert_eq!(analysis.incidents.len(), 1);
}
