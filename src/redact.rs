const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "api-key",
    "authorization",
    "auth",
    "credential",
    "private_key",
    "session",
    "cookie",
];

fn luhn_ok(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = (d - b'0') as u32;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum % 10 == 0
}

/// Redact secrets and personal identifiers before a message is stored,
/// clustered, or exported. Returns the cleaned text and how many
/// replacements were made. Idempotent by construction: the markers
/// contain no pattern that matches again.
pub fn redact(input: &str) -> (String, usize) {
    let mut count = 0usize;
    let mut text = redact_cards_and_phones(input, &mut count);
    text = redact_key_values(&text, &mut count);
    text = redact_bearer(&text, &mut count);
    text = redact_emails(&text, &mut count);
    text = redact_ips(&text, &mut count);
    text = redact_uuids(&text, &mut count);
    text = redact_long_secrets(&text, &mut count);
    (text, count)
}

fn redact_key_values(input: &str, count: &mut usize) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        let mut replaced = false;
        for key in SECRET_KEYS {
            if lower[i..].starts_with(key) {
                let before_ok = i == 0 || matches!(input[..i].chars().last().unwrap(), ' ' | '\t' | ',' | ';' | '{' | '[' | '(' | '"' | '\'');
                let after = i + key.len();
                if !before_ok || after >= input.len() {
                    continue;
                }
                // Separator: = or : with optional spaces and quote.
                let mut j = after;
                while j < input.len() && bytes[j] == b' ' {
                    j += 1;
                }
                if j >= input.len() || (bytes[j] != b'=' && bytes[j] != b':') {
                    continue;
                }
                j += 1;
                while j < input.len() && bytes[j] == b' ' {
                    j += 1;
                }
                let quoted = j < input.len() && (bytes[j] == b'"' || bytes[j] == b'\'');
                let quote = if quoted { bytes[j] } else { 0 };
                if quoted {
                    j += 1;
                }
                let value_start = j;
                while j < input.len() {
                    let c = bytes[j];
                    if quoted {
                        if c == quote {
                            break;
                        }
                    } else if c == b' ' || c == b',' || c == b';' || c == b'}' || (c == b']' && bytes[value_start] != b'[') {
                        break;
                    }
                    j += 1;
                }
                if j == value_start {
                    continue;
                }
                let value = &input[value_start..j];
                if value == "[REDACTED]" {
                    continue;
                }
                out.push_str(&input[i..value_start]);
                out.push_str("[REDACTED]");
                *count += 1;
                i = j;
                replaced = true;
                break;
            }
        }
        if !replaced {
            let ch_len = input[i..].chars().next().unwrap().len_utf8();
            out.push_str(&input[i..i + ch_len]);
            i += ch_len;
        }
    }
    out
}

fn redact_bearer(input: &str, count: &mut usize) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if lower[i..].starts_with("bearer ") {
            let mut j = i + 7;
            let bytes = input.as_bytes();
            while j < input.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'.' | b'-' | b'_' | b'~' | b'+' | b'/' | b'='))
            {
                j += 1;
            }
            if j > i + 7 && &input[i + 7..j] != "[REDACTED]" {
                out.push_str(&input[i..i + 7]);
                out.push_str("[REDACTED]");
                *count += 1;
                i = j;
                continue;
            }
        }
        let ch_len = input[i..].chars().next().unwrap().len_utf8();
        out.push_str(&input[i..i + ch_len]);
        i += ch_len;
    }
    out
}

fn redact_emails(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    for token in split_keep_space(input) {
        if token.trim().is_empty() {
            out.push_str(token);
            continue;
        }
        let (prefix, rest) = match token.rfind('=') {
            Some(eq) => (&token[..=eq], &token[eq + 1..]),
            None => ("", token),
        };
        let trimmed = rest.trim_matches(|c| matches!(c, ',' | ';' | '(' | ')' | '<' | '>' | '"' | '\''));
        let lead = prefix.len() + (rest.len() - rest.trim_start_matches(|c| matches!(c, ',' | ';' | '(' | ')' | '<' | '>' | '"' | '\'')).len());
        if is_email(trimmed) {
            out.push_str(&token[..lead]);
            out.push_str("[EMAIL]");
            out.push_str(&token[lead + trimmed.len()..]);
            *count += 1;
        } else {
            out.push_str(token);
        }
    }
    out
}

pub fn is_email(s: &str) -> bool {
    let mut parts = s.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !local.is_empty()
        && local.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '%'))
        && domain.contains('.')
        && domain.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn split_keep_space(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < input.len() {
        if bytes[i] == b' ' || bytes[i] == b'\t' {
            if start < i {
                parts.push(&input[start..i]);
            }
            let ws_start = i;
            while i < input.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            parts.push(&input[ws_start..i]);
            start = i;
        } else {
            i += 1;
        }
    }
    if start < input.len() {
        parts.push(&input[start..]);
    }
    parts
}

fn redact_cards_and_phones(input: &str, count: &mut usize) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if bytes[i].is_ascii_digit() {
            // Scan a run of digits with single space or dash separators.
            let mut j = i;
            let mut digits: Vec<u8> = Vec::new();
            while j < input.len() {
                if bytes[j].is_ascii_digit() {
                    digits.push(bytes[j]);
                    j += 1;
                } else if (bytes[j] == b' ' || bytes[j] == b'-')
                    && j + 1 < input.len()
                    && bytes[j + 1].is_ascii_digit()
                    && digits.len() >= 3
                {
                    j += 1;
                } else {
                    break;
                }
            }
            let span = &input[i..j];
            let has_sep = span.contains(' ') || span.contains('-');
            if (13..=19).contains(&digits.len()) && luhn_ok(&digits) {
                out.push_str("[CARD]");
                *count += 1;
                i = j;
                continue;
            }
            if digits.len() == 10 && has_sep {
                out.push_str("[PHONE]");
                *count += 1;
                i = j;
                continue;
            }
            if digits.len() == 9 && span.matches('-').count() == 2 {
                out.push_str("[ID]");
                *count += 1;
                i = j;
                continue;
            }
            out.push_str(span);
            i = j;
        } else {
            let ch_len = input[i..].chars().next().unwrap().len_utf8();
            out.push_str(&input[i..i + ch_len]);
            i += ch_len;
        }
    }
    out
}

pub fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u32>().map(|v| v <= 255).unwrap_or(false)
        })
}

fn redact_ips(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    for token in split_keep_space(input) {
        if token.trim().is_empty() {
            out.push_str(token);
            continue;
        }
        let (prefix, rest) = match token.rfind('=') {
            Some(eq) => (&token[..=eq], &token[eq + 1..]),
            None => ("", token),
        };
        let core = rest.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.');
        let lead = prefix.len() + rest.find(core).unwrap_or(0);
        if !core.is_empty() && is_ipv4(core) {
            out.push_str(&token[..lead]);
            out.push_str("[IP]");
            out.push_str(&token[lead + core.len()..]);
            *count += 1;
        } else {
            out.push_str(token);
        }
    }
    out
}

pub fn is_uuid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12].iter().zip(&parts).all(|(len, part)| {
            part.len() == *len && part.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

fn redact_uuids(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    for token in split_keep_space(input) {
        if token.trim().is_empty() {
            out.push_str(token);
            continue;
        }
        // Handle key=value and trailing punctuation.
        let (prefix, rest) = match token.rfind('=') {
            Some(eq) => (&token[..=eq], &token[eq + 1..]),
            None => ("", token),
        };
        let core = rest.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        let lead = rest.find(core).unwrap_or(0);
        if !core.is_empty() && is_uuid(core) {
            out.push_str(prefix);
            out.push_str(&rest[..lead]);
            out.push_str("[UUID]");
            out.push_str(&rest[lead + core.len()..]);
            *count += 1;
        } else {
            out.push_str(token);
        }
    }
    out
}

fn redact_long_secrets(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    for token in split_keep_space(input) {
        if token.trim().is_empty() {
            out.push_str(token);
            continue;
        }
        let (prefix, rest) = match token.rfind('=') {
            Some(eq) => (&token[..=eq], &token[eq + 1..]),
            None => ("", token),
        };
        let core = rest.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_');
        let lead = prefix.len() + rest.find(core).unwrap_or(0);
        let aws = core.len() == 20 && core.starts_with("AKIA");
        let long_hex = core.len() >= 32 && core.bytes().all(|b| b.is_ascii_hexdigit());
        let sk = core.len() >= 20 && (core.starts_with("sk-") || core.starts_with("ghp_") || core.starts_with("xoxb-"));
        if aws || long_hex || sk {
            out.push_str(&token[..lead]);
            out.push_str("[REDACTED]");
            out.push_str(&token[lead + core.len()..]);
            *count += 1;
        } else {
            out.push_str(token);
        }
    }
    out
}
