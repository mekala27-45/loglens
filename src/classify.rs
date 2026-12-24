use crate::model::{Category, Severity};

/// Infer severity from message wording when the line carries no level.
/// Order matters: fatal wording wins over error wording, which wins
/// over warning wording, so "fatal error" never lands as ERROR.
pub fn infer_severity(message: &str) -> Option<Severity> {
    let m = message.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| m.contains(w));
    if has(&[
        "fatal", "panic", "out of memory", "oom killed", "segfault", "core dumped",
        "unrecoverable", "crash loop", "crashed",
    ]) {
        return Some(Severity::Fatal);
    }
    if has(&[
        "error", "failed", "failure", "exception", "traceback", "timed out", "timeout",
        "connection refused", "unavailable", "rejected", "denied", "invalid",
        "deadlock", "corrupt", "5xx", "status=500", "status=502", "status=503",
        "status=504", "http 500", "http 502", "http 503",
    ]) {
        return Some(Severity::Error);
    }
    if has(&[
        "warn", "deprecated", "retry", "retrying", "slow query", "near limit",
        "threshold", "fallback", "stale", "lag", "backpressure", "throttl",
        "rate limit", "status=429", "status=404", "not found",
    ]) {
        return Some(Severity::Warn);
    }
    if has(&["debug", "trace:", "cache hit", "cache miss"]) {
        return Some(Severity::Debug);
    }
    None
}

const RULES: &[(Category, &[&str])] = &[
    (
        Category::Database,
        &[
            "database", "postgres", "mysql", "sql", "query", "deadlock", "replication",
            "transaction", "connection pool", "db ", "db:", "mongo", "redis cluster down",
            "table", "index scan", "vacuum",
        ],
    ),
    (
        Category::Cache,
        &["cache", "redis", "memcached", "eviction", "ttl expired"],
    ),
    (
        Category::Auth,
        &[
            "auth", "login", "token expired", "permission", "unauthorized", "forbidden",
            "credential", "session expired", "sso", "oauth", "password",
        ],
    ),
    (
        Category::Payment,
        &[
            "payment", "charge", "invoice", "billing", "checkout", "refund", "card declined",
            "stripe", "payout",
        ],
    ),
    (
        Category::Queue,
        &[
            "queue", "kafka", "consumer lag", "dead letter", "message broker", "rabbitmq",
            "sqs", "topic partition", "offset",
        ],
    ),
    (
        Category::Network,
        &[
            "connection refused", "dns", "tls", "handshake", "socket", "network",
            "unreachable", "reset by peer", "broken pipe", "upstream", "gateway",
        ],
    ),
    (
        Category::Resource,
        &[
            "out of memory", "oom", "disk full", "no space", "cpu", "file descriptor",
            "too many open files", "memory pressure", "gc pause",
        ],
    ),
    (
        Category::Deployment,
        &[
            "deploy", "rollout", "migration", "container started", "pod", "kubernetes",
            "restart", "shutdown", "startup", "boot", "version",
        ],
    ),
    (
        Category::Http,
        &[
            "http", "request", "response", "status=", "endpoint", "route", "latency",
            "GET ", "POST ", "PUT ", "DELETE ", "PATCH ",
        ],
    ),
];

/// Classify a message into an operational category by keyword score.
/// The highest scoring category wins; ties keep the earlier rule, so
/// database beats generic http for "database request timed out".
pub fn classify_category(message: &str, service: &str) -> Category {
    let m = format!("{} {}", service, message).to_ascii_lowercase();
    let mut best: Option<(Category, usize)> = None;
    for (category, words) in RULES {
        let score = words.iter().filter(|w| m.contains(&w.to_ascii_lowercase())).count();
        if score > 0 && best.map(|(_, s)| score > s).unwrap_or(true) {
            best = Some((*category, score));
        }
    }
    match best {
        Some((category, _)) => category,
        None => {
            if message.trim().is_empty() {
                Category::Unknown
            } else {
                Category::Application
            }
        }
    }
}
