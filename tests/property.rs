use loglens::analyze::analyze;
use loglens::model::Config;
use loglens::redact::redact;
use loglens::template::mine_template;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // SplitMix64, deterministic across runs and platforms.
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn random_logs_keep_invariants() {
    let config = Config::default();
    let services = ["api", "billing", "worker", "cache"];
    let levels = ["INFO", "WARN", "ERROR", "DEBUG"];
    let messages = [
        "request completed status=200",
        "database query timed out table=orders",
        "cache hit key=session:42",
        "payment retry scheduled invoice_id=7",
        "upstream request failed status=502",
    ];
    for seed in 0..40u64 {
        let mut rng = Rng(0xC0FFEE + seed * 7919);
        let mut text = String::new();
        let lines = 20 + rng.below(120);
        for i in 0..lines {
            let minute = rng.below(60);
            let second = rng.below(60);
            let service = services[rng.below(4) as usize];
            let level = levels[rng.below(4) as usize];
            let message = messages[rng.below(5) as usize];
            text.push_str(&format!(
                "2026-12-22T10:{:02}:{:02}Z {} {} {} seq={}\n",
                minute, second, level, service, message, i
            ));
        }
        let analysis = analyze(&text, &config).unwrap();
        assert_eq!(analysis.entries.len() as u64, lines);
        let severity_total: usize = analysis.severity_counts.values().sum();
        assert_eq!(severity_total, analysis.entries.len());
        let template_total: usize = analysis.templates.iter().map(|t| t.count).sum();
        assert_eq!(template_total, analysis.entries.len());
        let service_total: usize = analysis.services.iter().map(|s| s.total).sum();
        assert_eq!(service_total, analysis.entries.len());
        // Deterministic: same input, same headline numbers.
        let again = analyze(&text, &config).unwrap();
        assert_eq!(again.templates.len(), analysis.templates.len());
        assert_eq!(again.bursts.len(), analysis.bursts.len());
        assert_eq!(again.incidents.len(), analysis.incidents.len());
        for entry in &analysis.entries {
            let (clean, _) = redact(&entry.message);
            assert_eq!(clean, entry.message);
            assert_eq!(mine_template(&entry.template), entry.template);
        }
    }
}
