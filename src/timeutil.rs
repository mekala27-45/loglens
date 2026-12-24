pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

pub fn valid_date(y: i64, m: u32, d: u32) -> bool {
    if !(1..=12).contains(&m) || d == 0 {
        return false;
    }
    let dim = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap(y) {
                29
            } else {
                28
            }
        }
    };
    d <= dim
}

pub fn epoch(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<i64> {
    if !valid_date(y, mo, d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h as i64 * 3600 + mi as i64 * 60 + s as i64)
}

pub fn format_epoch(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        mo,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

pub fn format_time(ts: i64) -> String {
    let secs = ts.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
}

fn digits(s: &str, start: usize, len: usize) -> Option<u32> {
    let part = s.get(start..start + len)?;
    if part.bytes().all(|b| b.is_ascii_digit()) {
        part.parse().ok()
    } else {
        None
    }
}

/// Parse an ISO-like timestamp at the start of `s`.
/// Accepts 2026-12-22T10:00:00Z, 2026-12-22 10:00:00,123 +02:00,
/// and date only. Returns epoch seconds and bytes consumed.
pub fn parse_iso_prefix(s: &str) -> Option<(i64, usize)> {
    let b = s.as_bytes();
    if b.len() < 10 {
        return None;
    }
    let y = digits(s, 0, 4)? as i64;
    if b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let mo = digits(s, 5, 2)?;
    let d = digits(s, 8, 2)?;
    if b.len() == 10 || (b[10] != b'T' && b[10] != b' ' && b[10] != b't') {
        return epoch(y, mo, d, 0, 0, 0).map(|e| (e, 10));
    }
    if b.len() < 19 || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let h = digits(s, 11, 2)?;
    let mi = digits(s, 14, 2)?;
    let sec = digits(s, 17, 2)?;
    let mut idx = 19;
    if idx < b.len() && (b[idx] == b'.' || b[idx] == b',') {
        let start = idx + 1;
        let mut j = start;
        while j < b.len() && b[j].is_ascii_digit() && j - start < 9 {
            j += 1;
        }
        if j > start {
            idx = j;
        }
    }
    let mut offset: i64 = 0;
    if idx < b.len() && (b[idx] == b'Z' || b[idx] == b'z') {
        idx += 1;
    } else if idx < b.len() && (b[idx] == b'+' || b[idx] == b'-') {
        let sign: i64 = if b[idx] == b'-' { -1 } else { 1 };
        let oh = digits(s, idx + 1, 2)?;
        let mut consumed = 3;
        let om = if idx + 3 < b.len() && b[idx + 3] == b':' {
            consumed = 6;
            digits(s, idx + 4, 2)?
        } else if idx + 4 < b.len() + 1 && s.len() >= idx + 5 {
            consumed = 5;
            digits(s, idx + 3, 2).unwrap_or(0)
        } else {
            0
        };
        if oh > 14 || om > 59 {
            return None;
        }
        offset = sign * (oh as i64 * 3600 + om as i64 * 60);
        idx += consumed;
    }
    epoch(y, mo, d, h, mi, sec).map(|e| (e - offset, idx))
}

pub fn parse_iso(s: &str) -> Option<i64> {
    let s = s.trim();
    // Bare epoch seconds or milliseconds.
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.len() >= 9 {
        let v: i64 = s.parse().ok()?;
        return Some(if s.len() >= 12 { v / 1000 } else { v });
    }
    let (e, used) = parse_iso_prefix(s)?;
    if s[used..].trim().is_empty() {
        Some(e)
    } else {
        None
    }
}

pub fn month_number(name: &str) -> Option<u32> {
    match name {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}
