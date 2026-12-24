use crate::timeutil::{epoch, format_epoch};

/// Deterministic sample: one hour across api, billing, and worker in
/// mixed plain, JSON, and syslog form. Baseline errors stay near one
/// per minute, then a database timeout burst hits billing and api
/// from minute 30 to 32 with a fatal cluster, secrets included so
/// redaction is visible in the output counts.
pub fn sample_logs() -> String {
    let base = epoch(2026, 12, 22, 10, 0, 0).unwrap();
    let mut lines: Vec<String> = Vec::new();
    let mut seq = 0u64;
    let mut next = move || {
        seq += 1;
        seq
    };
    for minute in 0..60i64 {
        let t = base + minute * 60;
        // Steady request traffic, plain form.
        for i in 0..6 {
            let n = next();
            lines.push(format!(
                "{} INFO api request completed path=/orders/{} status=200 duration_ms={}",
                format_epoch(t + i * 9),
                1000 + n,
                18 + (n * 7) % 90
            ));
        }
        // Worker jobs, JSON form.
        for i in 0..3 {
            let n = next();
            lines.push(format!(
                "{{\"ts\":\"{}\",\"level\":\"info\",\"service\":\"worker\",\"msg\":\"job completed job_id={} duration_ms={}\"}}",
                format_epoch(t + 5 + i * 17),
                5000 + n,
                120 + (n * 13) % 400
            ));
        }
        // Cache traffic, syslog form.
        let n = next();
        lines.push(format!(
            "<134>Dec 22 10:{:02}:{:02} edge1 cache[812]: cache hit key=session:{} ttl=300",
            minute,
            (n % 50) + 5,
            7000 + n
        ));
        // Occasional warnings.
        if minute % 7 == 3 {
            let n = next();
            lines.push(format!(
                "{} WARN api slow query on orders table duration_ms={}",
                format_epoch(t + 21),
                900 + (n % 800)
            ));
        }
        if minute % 11 == 5 {
            lines.push(format!(
                "{{\"ts\":\"{}\",\"level\":40,\"service\":\"billing\",\"msg\":\"payment retry scheduled invoice_id={}\"}}",
                format_epoch(t + 33),
                2000 + minute
            ));
        }
        // Baseline error, about one per minute.
        if minute % 2 == 0 {
            let n = next();
            lines.push(format!(
                "{} ERROR api upstream request failed status=502 request_id=req-{}",
                format_epoch(t + 41),
                9000 + n
            ));
        }
        // The incident: database timeouts burst for three minutes.
        if (30..=32).contains(&minute) {
            for i in 0..14 {
                let n = next();
                lines.push(format!(
                    "{{\"ts\":\"{}\",\"level\":\"error\",\"service\":\"billing\",\"msg\":\"database query timed out after {}ms table=payments host=db-primary\"}}",
                    format_epoch(t + i * 4),
                    5000 + (n % 900)
                ));
            }
            for i in 0..6 {
                let n = next();
                lines.push(format!(
                    "{} ERROR api database connection pool exhausted waiters={}",
                    format_epoch(t + 2 + i * 9),
                    20 + (n % 30)
                ));
            }
            if minute == 31 {
                for i in 0..3 {
                    lines.push(format!(
                        "{} FATAL billing payment worker crashed unrecoverable state shard={}",
                        format_epoch(t + 10 + i * 7),
                        i
                    ));
                }
            }
        }
        // A few lines carrying secrets and personal data.
        if minute == 12 {
            lines.push(format!(
                "{} INFO api login succeeded user=priya.sharma@example.com ip=203.0.113.44 token=tok_live_9f8e7d6c5b",
                format_epoch(t + 15)
            ));
        }
        if minute == 18 {
            lines.push(format!(
                "{{\"ts\":\"{}\",\"level\":\"warn\",\"service\":\"auth\",\"msg\":\"login failed for user bob@example.org password=hunter2secret\"}}",
                format_epoch(t + 15)
            ));
        }
        if minute == 44 {
            lines.push(format!(
                "{} ERROR billing charge failed card=4242 4242 4242 4242 reason=card_declined",
                format_epoch(t + 15)
            ));
            lines.push("    at charge (billing/payments.rs:118)".to_string());
            lines.push("    Caused by: gateway timeout".to_string());
        }
    }
    lines.join("\n") + "\n"
}
