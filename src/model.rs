use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Severity::Trace => "TRACE",
            Severity::Debug => "DEBUG",
            Severity::Info => "INFO",
            Severity::Warn => "WARN",
            Severity::Error => "ERROR",
            Severity::Fatal => "FATAL",
        }
    }
    pub fn is_error(self) -> bool {
        matches!(self, Severity::Error | Severity::Fatal)
    }
    pub fn weight(self) -> f64 {
        match self {
            Severity::Trace => 0.0,
            Severity::Debug => 0.1,
            Severity::Info => 0.25,
            Severity::Warn => 1.0,
            Severity::Error => 4.0,
            Severity::Fatal => 10.0,
        }
    }
    pub fn from_word(word: &str) -> Option<Severity> {
        match word.trim().trim_matches(|c| matches!(c, '[' | ']' | '(' | ')' | ':' | ','))
            .to_ascii_uppercase().as_str()
        {
            "TRACE" | "VERBOSE" => Some(Severity::Trace),
            "DEBUG" | "DBG" => Some(Severity::Debug),
            "INFO" | "INFORMATION" | "NOTICE" | "LOG" => Some(Severity::Info),
            "WARN" | "WARNING" | "WRN" => Some(Severity::Warn),
            "ERROR" | "ERR" | "SEVERE" => Some(Severity::Error),
            "FATAL" | "CRITICAL" | "CRIT" | "PANIC" | "EMERGENCY" | "ALERT" => {
                Some(Severity::Fatal)
            }
            _ => None,
        }
    }
    pub fn from_syslog_priority(priority: u32) -> Severity {
        match priority % 8 {
            0 | 1 | 2 => Severity::Fatal,
            3 => Severity::Error,
            4 => Severity::Warn,
            5 | 6 => Severity::Info,
            _ => Severity::Debug,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeveritySource {
    Explicit,
    SyslogPriority,
    NumericLevel,
    Inferred,
    Default,
}

impl SeveritySource {
    pub fn name(self) -> &'static str {
        match self {
            SeveritySource::Explicit => "explicit",
            SeveritySource::SyslogPriority => "syslog priority",
            SeveritySource::NumericLevel => "numeric level",
            SeveritySource::Inferred => "inferred",
            SeveritySource::Default => "default",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    Database,
    Network,
    Auth,
    Payment,
    Cache,
    Queue,
    Http,
    Resource,
    Deployment,
    Application,
    Unknown,
}

impl Category {
    pub fn name(self) -> &'static str {
        match self {
            Category::Database => "database",
            Category::Network => "network",
            Category::Auth => "auth",
            Category::Payment => "payment",
            Category::Cache => "cache",
            Category::Queue => "queue",
            Category::Http => "http",
            Category::Resource => "resource",
            Category::Deployment => "deployment",
            Category::Application => "application",
            Category::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogFormat {
    Plain,
    Json,
    Syslog,
}

impl LogFormat {
    pub fn name(self) -> &'static str {
        match self {
            LogFormat::Plain => "plain",
            LogFormat::Json => "json",
            LogFormat::Syslog => "syslog",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub line_no: usize,
    pub timestamp: Option<i64>,
    pub service: String,
    pub host: Option<String>,
    pub severity: Severity,
    pub severity_source: SeveritySource,
    pub category: Category,
    pub message: String,
    pub template: String,
    pub format: LogFormat,
    pub fields: BTreeMap<String, String>,
    pub stack_lines: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub bucket_seconds: i64,
    pub burst_z: f64,
    pub burst_min_count: usize,
    pub merge_similarity: f64,
    pub syslog_year: i64,
    pub max_line_bytes: usize,
    pub top_n: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            bucket_seconds: 60,
            burst_z: 3.5,
            burst_min_count: 5,
            merge_similarity: 0.7,
            syslog_year: 2026,
            max_line_bytes: 65_536,
            top_n: 20,
        }
    }
}

impl Config {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.bucket_seconds < 1 || self.bucket_seconds > 86_400 {
            problems.push("bucket_seconds must be between 1 and 86400".to_string());
        }
        if !(self.burst_z > 0.0 && self.burst_z <= 100.0) {
            problems.push("burst_z must be above 0 and at most 100".to_string());
        }
        if self.burst_min_count < 2 {
            problems.push("burst_min_count must be at least 2".to_string());
        }
        if !(0.0..=1.0).contains(&self.merge_similarity) {
            problems.push("merge_similarity must be between 0 and 1".to_string());
        }
        if !(1970..=2100).contains(&self.syslog_year) {
            problems.push("syslog_year must be between 1970 and 2100".to_string());
        }
        if self.max_line_bytes < 256 {
            problems.push("max_line_bytes must be at least 256".to_string());
        }
        if self.top_n == 0 || self.top_n > 500 {
            problems.push("top_n must be between 1 and 500".to_string());
        }
        problems
    }
}

#[derive(Debug, Clone)]
pub struct TemplateCluster {
    pub template: String,
    pub count: usize,
    pub error_count: usize,
    pub services: Vec<String>,
    pub max_severity: Severity,
    pub category: Category,
    pub first_seen: Option<i64>,
    pub last_seen: Option<i64>,
    pub example: String,
}

#[derive(Debug, Clone)]
pub struct Burst {
    pub scope: String,
    pub bucket_start: i64,
    pub count: usize,
    pub baseline_median: f64,
    pub z_score: f64,
    pub ratio: f64,
}

#[derive(Debug, Clone)]
pub struct ServiceRank {
    pub service: String,
    pub total: usize,
    pub errors: usize,
    pub fatals: usize,
    pub warnings: usize,
    pub error_rate: f64,
    pub trend: f64,
    pub score: f64,
    pub top_template: String,
}

#[derive(Debug, Clone)]
pub struct Incident {
    pub start: i64,
    pub end: i64,
    pub peak_bucket_count: usize,
    pub total_errors: usize,
    pub max_severity: Severity,
    pub services: Vec<String>,
    pub templates: Vec<String>,
    pub title: String,
}

#[derive(Debug, Clone)]
pub struct Analysis {
    pub entries: Vec<LogEntry>,
    pub templates: Vec<TemplateCluster>,
    pub services: Vec<ServiceRank>,
    pub bursts: Vec<Burst>,
    pub incidents: Vec<Incident>,
    pub severity_counts: BTreeMap<String, usize>,
    pub category_counts: BTreeMap<String, usize>,
    pub format_counts: BTreeMap<String, usize>,
    pub redaction_count: usize,
    pub stack_line_count: usize,
    pub first_seen: Option<i64>,
    pub last_seen: Option<i64>,
}

impl Analysis {
    pub fn error_count(&self) -> usize {
        self.entries.iter().filter(|e| e.severity.is_error()).count()
    }
    pub fn fatal_count(&self) -> usize {
        self.entries.iter().filter(|e| e.severity == Severity::Fatal).count()
    }
}
