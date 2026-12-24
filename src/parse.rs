use crate::classify::{classify_category, infer_severity};
use crate::json::{self, Json};
use crate::model::{Config, LogEntry, LogFormat, Severity, SeveritySource};
use crate::redact::redact;
use crate::template::mine_template;
use crate::timeutil;
use std::collections::BTreeMap;

pub struct Parsed {
    pub entries: Vec<LogEntry>,
    pub redaction_count: usize,
    pub stack_line_count: usize,
}

fn finish(
    line_no: usize,
    timestamp: Option<i64>,
    service: String,
    host: Option<String>,
    severity: Option<(Severity, SeveritySource)>,
    message: String,
    format: LogFormat,
    mut fields: BTreeMap<String, String>,
    redactions: &mut usize,
) -> LogEntry {
    let (message, n) = redact(&message);
    *redactions += n;
    for value in fields.values_mut() {
        let (clean, n) = redact(value);
        *value = clean;
        *redactions += n;
    }
    let (severity, severity_source) = match severity {
        Some(pair) => pair,
        None => match infer_severity(&message) {
            Some(s) => (s, SeveritySource::Inferred),
            None => (Severity::Info, SeveritySource::Default),
        },
    };
    let service = if service.trim().is_empty() {
        "unknown".to_string()
    } else {
        service.trim().to_string()
    };
    let category = classify_category(&message, &service);
    let template = mine_template(&message);
    LogEntry {
        line_no,
        timestamp,
        service,
        host,
        severity,
        severity_source,
        category,
        message,
        template,
        format,
        fields,
        stack_lines: Vec::new(),
    }
}

fn is_stack_continuation(line: &str) -> bool {
    let trimmed = line.trim_start();
    (line.starts_with(' ') || line.starts_with('\t'))
        && (trimmed.starts_with("at ")
            || trimmed.starts_with("Caused by")
            || trimmed.starts_with("...")
            || trimmed.starts_with("File \"")
            || trimmed.starts_with("Traceback")
            || trimmed.contains("Exception")
            || trimmed.starts_with("goroutine ")
            || trimmed.starts_with('#'))
        || trimmed.starts_with("Caused by:")
        || trimmed.starts_with("Traceback (most recent call last)")
}

/// Parse a whole log text. Plain, JSON lines, and syslog (both the
/// classic BSD form and RFC 5424) can mix in one file. Stack trace
/// continuation lines attach to the previous entry. Broken JSON,
/// binary content, and oversized lines refuse the whole input with
/// every problem listed, because a partial read would skew rates.
pub fn parse_logs(input: &str, config: &Config) -> Result<Parsed, Vec<String>> {
    let mut problems = config.validate();
    if input.trim().is_empty() {
        problems.push("input is empty".to_string());
    }
    if input.contains('\0') {
        problems.push("input contains NUL bytes, it looks binary".to_string());
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    let mut entries: Vec<LogEntry> = Vec::new();
    let mut redactions = 0usize;
    let mut stack_lines = 0usize;
    for (index, raw_line) in input.lines().enumerate() {
        let line_no = index + 1;
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if line.len() > config.max_line_bytes {
            problems.push(format!(
                "line {} is {} bytes, over the {} byte limit",
                line_no,
                line.len(),
                config.max_line_bytes
            ));
            continue;
        }
        if is_stack_continuation(line) && !entries.is_empty() {
            let (clean, n) = redact(line.trim());
            redactions += n;
            stack_lines += 1;
            entries.last_mut().unwrap().stack_lines.push(clean);
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with('{') {
            match parse_json_line(trimmed, line_no, &mut redactions) {
                Ok(entry) => entries.push(entry),
                Err(problem) => problems.push(problem),
            }
        } else if trimmed.starts_with('<') {
            match parse_syslog_line(trimmed, line_no, config, &mut redactions) {
                Some(entry) => entries.push(entry),
                None => entries.push(parse_plain_line(line, line_no, &mut redactions)),
            }
        } else if looks_like_syslog(trimmed) {
            match parse_bsd_syslog(trimmed, line_no, config, &mut redactions) {
                Some(entry) => entries.push(entry),
                None => entries.push(parse_plain_line(line, line_no, &mut redactions)),
            }
        } else {
            entries.push(parse_plain_line(line, line_no, &mut redactions));
        }
    }
    if entries.is_empty() && problems.is_empty() {
        problems.push("no log entries found".to_string());
    }
    if problems.is_empty() {
        Ok(Parsed { entries, redaction_count: redactions, stack_line_count: stack_lines })
    } else {
        Err(problems)
    }
}

fn numeric_level(value: f64) -> Option<Severity> {
    // Pino and Bunyan style: 10 trace, 20 debug, 30 info, 40 warn,
    // 50 error, 60 fatal. Small integers map as syslog severity.
    if value >= 10.0 {
        Some(match value as i64 {
            0..=15 => Severity::Trace,
            16..=25 => Severity::Debug,
            26..=35 => Severity::Info,
            36..=45 => Severity::Warn,
            46..=55 => Severity::Error,
            _ => Severity::Fatal,
        })
    } else if (0.0..=7.0).contains(&value) {
        Some(Severity::from_syslog_priority(value as u32))
    } else {
        None
    }
}

fn parse_json_line(
    line: &str,
    line_no: usize,
    redactions: &mut usize,
) -> Result<LogEntry, String> {
    let value = json::parse(line)
        .map_err(|e| format!("line {} is not valid JSON: {}", line_no, e))?;
    let Json::Obj(map) = &value else {
        return Err(format!("line {} is JSON but not an object", line_no));
    };
    let pick = |keys: &[&str]| keys.iter().find_map(|k| map.get(*k));
    let timestamp = pick(&["ts", "timestamp", "time", "@timestamp", "datetime", "epoch"])
        .and_then(|v| match v {
            Json::Num(n, _) => {
                let v = *n as i64;
                Some(if v > 10_000_000_000 { v / 1000 } else { v })
            }
            Json::Str(s) => timeutil::parse_iso(s),
            _ => None,
        });
    let severity = pick(&["level", "severity", "lvl", "priority"]).and_then(|v| match v {
        Json::Str(s) => Severity::from_word(s).map(|sev| (sev, SeveritySource::Explicit)),
        Json::Num(n, _) => numeric_level(*n).map(|sev| (sev, SeveritySource::NumericLevel)),
        _ => None,
    });
    let service = pick(&["service", "app", "logger", "component", "name", "svc"])
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let host = pick(&["host", "hostname", "instance"])
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let message = pick(&["msg", "message", "event", "text", "error", "err"])
        .map(|v| v.display())
        .unwrap_or_default();
    if message.trim().is_empty() {
        return Err(format!("line {} JSON object has no message field", line_no));
    }
    let consumed = [
        "ts", "timestamp", "time", "@timestamp", "datetime", "epoch", "level", "severity",
        "lvl", "priority", "service", "app", "logger", "component", "name", "svc", "host",
        "hostname", "instance", "msg", "message", "event", "text",
    ];
    let mut fields = BTreeMap::new();
    for (key, value) in map {
        if !consumed.contains(&key.as_str()) {
            fields.insert(key.clone(), value.display());
        }
    }
    Ok(finish(
        line_no,
        timestamp,
        service,
        host,
        severity,
        message,
        LogFormat::Json,
        fields,
        redactions,
    ))
}

fn split_priority(line: &str) -> Option<(u32, &str)> {
    let close = line.find('>')?;
    if close > 5 {
        return None;
    }
    let priority: u32 = line[1..close].parse().ok()?;
    if priority > 191 {
        return None;
    }
    Some((priority, line[close + 1..].trim_start()))
}

fn parse_syslog_line(
    line: &str,
    line_no: usize,
    config: &Config,
    redactions: &mut usize,
) -> Option<LogEntry> {
    let (priority, rest) = split_priority(line)?;
    let severity = Severity::from_syslog_priority(priority);
    // RFC 5424: version, timestamp, host, app, procid, msgid, data, msg.
    if let Some(after_version) = rest.strip_prefix("1 ") {
        let mut parts = after_version.splitn(6, ' ');
        let ts_raw = parts.next()?;
        let host = parts.next()?;
        let app = parts.next()?;
        let _procid = parts.next()?;
        let _msgid = parts.next()?;
        let tail = parts.next().unwrap_or("");
        let message = if let Some(stripped) = tail.strip_prefix('-') {
            stripped.trim_start().to_string()
        } else if tail.starts_with('[') {
            match tail.find("] ") {
                Some(end) => tail[end + 2..].to_string(),
                None => tail.to_string(),
            }
        } else {
            tail.to_string()
        };
        let timestamp = if ts_raw == "-" { None } else { timeutil::parse_iso(ts_raw) };
        return Some(finish(
            line_no,
            timestamp,
            app.to_string(),
            Some(host.to_string()),
            Some((severity, SeveritySource::SyslogPriority)),
            message,
            LogFormat::Syslog,
            BTreeMap::new(),
            redactions,
        ));
    }
    // Classic form with priority: Dec 22 10:00:00 host service[pid]: msg
    parse_bsd_body(rest, line_no, config, Some(severity), redactions)
}

fn looks_like_syslog(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let Some(month) = parts.next() else { return false };
    timeutil::month_number(month).is_some()
        && parts.next().map(|d| d.bytes().all(|b| b.is_ascii_digit())).unwrap_or(false)
}

fn parse_bsd_syslog(
    line: &str,
    line_no: usize,
    config: &Config,
    redactions: &mut usize,
) -> Option<LogEntry> {
    parse_bsd_body(line, line_no, config, None, redactions)
}

fn parse_bsd_body(
    line: &str,
    line_no: usize,
    config: &Config,
    priority_severity: Option<Severity>,
    redactions: &mut usize,
) -> Option<LogEntry> {
    // Mon DD HH:MM:SS host service[pid]: message
    let bytes = line.as_bytes();
    if line.len() < 20 {
        return None;
    }
    let month = timeutil::month_number(line.get(0..3)?)?;
    let day: u32 = line.get(4..6)?.trim().parse().ok()?;
    if bytes.get(6) != Some(&b' ') || bytes.get(9) != Some(&b':') || bytes.get(12) != Some(&b':') {
        return None;
    }
    let h: u32 = line.get(7..9)?.parse().ok()?;
    let mi: u32 = line.get(10..12)?.parse().ok()?;
    let s: u32 = line.get(13..15)?.parse().ok()?;
    let timestamp = timeutil::epoch(config.syslog_year, month, day, h, mi, s)?;
    let rest = line.get(16..)?.trim_start();
    let (host, rest) = rest.split_once(' ')?;
    let (service_raw, message) = rest.split_once(": ")?;
    let service = service_raw.split('[').next().unwrap_or(service_raw).trim().to_string();
    let severity = priority_severity.map(|sev| (sev, SeveritySource::SyslogPriority));
    Some(finish(
        line_no,
        Some(timestamp),
        service,
        Some(host.to_string()),
        severity,
        message.to_string(),
        LogFormat::Syslog,
        BTreeMap::new(),
        redactions,
    ))
}

fn parse_plain_line(line: &str, line_no: usize, redactions: &mut usize) -> LogEntry {
    let mut rest = line.trim();
    // Optional leading timestamp, bracketed or bare.
    let mut timestamp = None;
    let bracketed = rest.strip_prefix('[').and_then(|inner| {
        let close = inner.find(']')?;
        let (ts, used) = timeutil::parse_iso_prefix(&inner[..close])?;
        if inner[..close][used..].trim().is_empty() {
            Some((ts, close + 2))
        } else {
            None
        }
    });
    if let Some((ts, used)) = bracketed {
        timestamp = Some(ts);
        rest = rest[used..].trim_start();
    } else if let Some((ts, used)) = timeutil::parse_iso_prefix(rest) {
        // Only treat as timestamp when a time part is present or the
        // next token looks like a level or service, so a message that
        // starts with a date keeps its words.
        let tail = rest[used..].trim_start();
        let has_time = rest.get(10..11) == Some("T") || rest.get(13..14) == Some(":");
        if has_time && !tail.is_empty() {
            timestamp = Some(ts);
            rest = tail;
        }
    }
    // Level and service in either order: ERROR api msg,
    // [ERROR] [api] msg, api ERROR msg, ERROR [api] msg.
    let mut severity = None;
    let mut service = String::new();
    for _ in 0..3 {
        let (token, tail) = split_token(rest);
        if token.is_empty() {
            break;
        }
        let clean = token.trim_matches(|c| matches!(c, '[' | ']' | '(' | ')' | ':' | ','));
        if severity.is_none() {
            if let Some(sev) = Severity::from_word(clean) {
                severity = Some((sev, SeveritySource::Explicit));
                rest = tail;
                continue;
            }
        }
        if service.is_empty()
            && token.starts_with('[')
            && token.ends_with(']')
            && !clean.is_empty()
            && Severity::from_word(clean).is_none()
        {
            service = clean.to_string();
            rest = tail;
            continue;
        }
        break;
    }
    // service: message or service - message when no service yet and
    // the head is a single identifier-like token.
    if service.is_empty() {
        if let Some((head, tail)) = rest.split_once(": ") {
            if is_service_token(head) && !tail.trim().is_empty() {
                service = head.trim().to_string();
                rest = tail;
            }
        }
    }
    if service.is_empty() {
        let (token, tail) = split_token(rest);
        if severity.is_some() && is_service_token(token) && !tail.is_empty() {
            // ERROR api request failed: next token is the service when
            // the token after it is not a verb-like lowercase start of
            // a sentence. Keep it simple: identifier with dash, dot,
            // underscore, or a known suffix counts as service.
            if token.contains(['-', '_', '.'])
                || ["api", "worker", "web", "db", "gateway", "auth", "billing", "queue", "cache", "scheduler", "frontend", "backend"]
                    .contains(&token)
            {
                service = token.to_string();
                rest = tail;
            }
        }
    }
    // Trailing key=value pairs become fields, message keeps the rest.
    let mut fields = BTreeMap::new();
    let mut message_tokens: Vec<&str> = Vec::new();
    for token in rest.split_whitespace() {
        if let Some((key, value)) = token.split_once('=') {
            if !key.is_empty()
                && key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                && !value.is_empty()
                && message_tokens.len() >= 2
            {
                fields.insert(key.to_string(), value.trim_matches(',').to_string());
                message_tokens.push(token);
                continue;
            }
        }
        message_tokens.push(token);
    }
    let message = message_tokens.join(" ");
    finish(
        line_no,
        timestamp,
        service,
        None,
        severity,
        message,
        LogFormat::Plain,
        fields,
        redactions,
    )
}

fn split_token(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    match s.find(char::is_whitespace) {
        Some(idx) => (&s[..idx], s[idx..].trim_start()),
        None => (s, ""),
    }
}

fn is_service_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 40
        && token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && token.chars().next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false)
}
