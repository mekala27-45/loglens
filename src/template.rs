use crate::redact::{is_email, is_ipv4, is_uuid};

fn is_numberish(s: &str) -> bool {
    let s = s.trim_start_matches(['-', '+']);
    if s.is_empty() {
        return false;
    }
    let mut digits = 0;
    let mut dots = 0;
    for c in s.chars() {
        if c.is_ascii_digit() {
            digits += 1;
        } else if c == '.' || c == ',' {
            dots += 1;
        } else if c == '%' && digits > 0 {
            // trailing percent
        } else {
            return false;
        }
    }
    digits > 0 && dots <= 1
}

fn is_duration(s: &str) -> bool {
    for unit in ["ms", "us", "ns", "s", "m", "h"] {
        if let Some(head) = s.strip_suffix(unit) {
            if is_numberish(head) {
                return true;
            }
        }
    }
    false
}

fn is_hex(s: &str) -> bool {
    let s = s.strip_prefix("0x").unwrap_or(s);
    s.len() >= 8 && s.bytes().all(|b| b.is_ascii_hexdigit())
        && s.bytes().any(|b| b.is_ascii_alphabetic())
}

fn mask_token(token: &str) -> String {
    if token.contains("<*>") || token.contains("<STR>") || token.contains("<URL>") {
        return token.to_string();
    }
    if token.contains('<') || token.contains('>') {
        return "<*>".to_string();
    }
    // Split leading and trailing punctuation so "user=42," keeps shape.
    let lead_len = token.len() - token.trim_start_matches(|c: char| matches!(c, '(' | '[' | '{' | '<')).len();
    let trail_len = if token.contains('[') { 0 } else { token.len() - token.trim_end_matches(|c: char| matches!(c, ')' | ']' | '}' | '>' | ',' | ';' | ':' | '.')).len() };
    if lead_len + trail_len >= token.len() {
        return token.to_string();
    }
    let lead = &token[..lead_len];
    let core = &token[lead_len..token.len() - trail_len];
    let trail = &token[token.len() - trail_len..];
    let masked = mask_core(core);
    format!("{}{}{}", lead, masked, trail)
}

fn mask_core(core: &str) -> String {
    if core.is_empty() || core.starts_with('<') || core.starts_with('[') {
        return core.to_string();
    }
    if let Some(eq) = core.find('=') {
        let (key, value) = core.split_at(eq);
        let value = &value[1..];
        if !key.is_empty()
            && key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            && !value.is_empty()
        {
            if value.starts_with('[') && value.ends_with(']') {
                return core.to_string();
            }
            if value.starts_with('/') {
                let parts: Vec<&str> = value.split('/').collect();
                if parts.len() > 2 {
                    return format!("{}=/{}/<*>", key, parts[1]);
                }
                return core.to_string();
            }
            if matches!(key, "status" | "code" | "status_code") && is_numberish(value) {
                return core.to_string();
            }
            // Keep short enum-like values, mask anything variable.
            let keep = value.len() <= 20
                && value.chars().all(|c| c.is_ascii_alphabetic() || c == '_')
                && !matches!(key, "user" | "id" | "trace" | "session");
            if keep {
                return core.to_string();
            }
            return format!("{}=<*>", key);
        }
    }
    if is_uuid(core) || is_ipv4(core) || is_email(core) {
        return "<*>".to_string();
    }
    if core.contains("://") {
        return "<URL>".to_string();
    }
    if core.starts_with('/') && core.len() > 1 {
        // Path segments: keep first segment, mask the rest when variable.
        let parts: Vec<&str> = core.split('/').collect();
        if parts.len() > 2 {
            return format!("/{}/<*>", parts[1]);
        }
        return core.to_string();
    }
    if is_numberish(core) || is_duration(core) || is_hex(core) {
        return "<*>".to_string();
    }
    // Mixed alphanumeric ids like usr_9182, ord-551, req9f2ab.
    let has_digit = core.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = core.bytes().any(|b| b.is_ascii_alphabetic());
    if has_digit && has_alpha {
        if let Some(pos) = core.find(|c: char| c == '_' || c == '-') {
            let (head, _) = core.split_at(pos);
            if !head.is_empty() && head.chars().all(|c| c.is_ascii_alphabetic()) {
                return format!("{}_<*>", head);
            }
        }
        return "<*>".to_string();
    }
    core.to_string()
}

/// Mine a template from a redacted message: quoted strings, numbers,
/// durations, identifiers, addresses, and key values become wildcards
/// so the same event with different variables clusters together.
/// Idempotent: masking a template returns the template.
pub fn mine_template(message: &str) -> String {
    // Mask quoted spans first.
    let mut stage = String::with_capacity(message.len());
    let mut chars = message.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' || c == '\'' {
            let quote = c;
            let mut inner = String::new();
            let mut closed = false;
            for next in chars.by_ref() {
                if next == quote {
                    closed = true;
                    break;
                }
                inner.push(next);
            }
            if closed && !inner.is_empty() && !inner.contains(' ') {
                // Single word quoted value is a variable.
                stage.push_str("<STR>");
            } else if closed {
                stage.push_str("<STR>");
            } else {
                stage.push(quote);
                stage.push_str(&inner);
            }
        } else {
            stage.push(c);
        }
    }
    stage
        .split_whitespace()
        .map(mask_token)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Token similarity between two templates, 0 to 1. Wildcards match
/// any token. Used to merge near identical templates that differ in
/// one variable word the masker did not know about.
pub fn similarity(a: &str, b: &str) -> f64 {
    let ta: Vec<&str> = a.split_whitespace().collect();
    let tb: Vec<&str> = b.split_whitespace().collect();
    if ta.is_empty() || tb.is_empty() || ta.len() != tb.len() {
        return 0.0;
    }
    let matches = ta
        .iter()
        .zip(&tb)
        .filter(|(x, y)| x == y || x.contains("<*>") || y.contains("<*>"))
        .count();
    matches as f64 / ta.len() as f64
}

/// Generalize two similar templates: positions that differ become
/// wildcards, shared words stay.
pub fn generalize(a: &str, b: &str) -> String {
    let ta: Vec<&str> = a.split_whitespace().collect();
    let tb: Vec<&str> = b.split_whitespace().collect();
    if ta.len() != tb.len() {
        return a.to_string();
    }
    ta.iter()
        .zip(&tb)
        .map(|(x, y)| if x == y { *x } else { "<*>" })
        .collect::<Vec<_>>()
        .join(" ")
}
