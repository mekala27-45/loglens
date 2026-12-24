use crate::model::*;
use crate::parse::parse_logs;
use crate::template::{generalize, similarity};
use std::collections::{BTreeMap, BTreeSet};

pub fn analyze(input: &str, config: &Config) -> Result<Analysis, Vec<String>> {
    let parsed = parse_logs(input, config)?;
    Ok(analyze_entries(parsed.entries, parsed.redaction_count, parsed.stack_line_count, config))
}

pub fn analyze_entries(
    entries: Vec<LogEntry>,
    redaction_count: usize,
    stack_line_count: usize,
    config: &Config,
) -> Analysis {
    let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut category_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut format_counts: BTreeMap<String, usize> = BTreeMap::new();
    for entry in &entries {
        *severity_counts.entry(entry.severity.name().to_string()).or_default() += 1;
        *category_counts.entry(entry.category.name().to_string()).or_default() += 1;
        *format_counts.entry(entry.format.name().to_string()).or_default() += 1;
    }
    let first_seen = entries.iter().filter_map(|e| e.timestamp).min();
    let last_seen = entries.iter().filter_map(|e| e.timestamp).max();
    let templates = cluster_templates(&entries, config);
    let bursts = detect_bursts(&entries, &templates, config);
    let incidents = build_incidents(&entries, &bursts, config);
    let services = rank_services(&entries, &templates);
    Analysis {
        entries,
        templates,
        services,
        bursts,
        incidents,
        severity_counts,
        category_counts,
        format_counts,
        redaction_count,
        stack_line_count,
        first_seen,
        last_seen,
    }
}

/// Cluster entries by mined template, then merge near identical
/// templates (same token count, similarity at or above the config
/// threshold) into a generalized template. Merging runs in count
/// order so the result is deterministic.
fn cluster_templates(entries: &[LogEntry], config: &Config) -> Vec<TemplateCluster> {
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, entry) in entries.iter().enumerate() {
        groups.entry(entry.template.clone()).or_default().push(idx);
    }
    let mut clusters: Vec<(String, Vec<usize>)> = groups.into_iter().collect();
    clusters.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
    let mut merged: Vec<(String, Vec<usize>)> = Vec::new();
    for (template, members) in clusters {
        let mut placed = false;
        for (existing_template, existing_members) in merged.iter_mut() {
            if similarity(existing_template, &template) >= config.merge_similarity
                && existing_template.split_whitespace().count()
                    == template.split_whitespace().count()
                && template.split_whitespace().count() >= 3
            {
                *existing_template = generalize(existing_template, &template);
                existing_members.extend(members.iter().copied());
                placed = true;
                break;
            }
        }
        if !placed {
            merged.push((template, members));
        }
    }
    let mut out: Vec<TemplateCluster> = merged
        .into_iter()
        .map(|(template, members)| {
            let mut services = BTreeSet::new();
            let mut error_count = 0;
            let mut max_severity = Severity::Trace;
            let mut first_seen = None;
            let mut last_seen = None;
            for &idx in &members {
                let entry = &entries[idx];
                services.insert(entry.service.clone());
                if entry.severity.is_error() {
                    error_count += 1;
                }
                if entry.severity > max_severity {
                    max_severity = entry.severity;
                }
                if let Some(ts) = entry.timestamp {
                    first_seen = Some(first_seen.map(|f: i64| f.min(ts)).unwrap_or(ts));
                    last_seen = Some(last_seen.map(|l: i64| l.max(ts)).unwrap_or(ts));
                }
            }
            let first = &entries[members[0]];
            TemplateCluster {
                template,
                count: members.len(),
                error_count,
                services: services.into_iter().collect(),
                max_severity,
                category: first.category,
                first_seen,
                last_seen,
                example: first.message.clone(),
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.error_count
            .cmp(&a.error_count)
            .then(b.count.cmp(&a.count))
            .then(a.template.cmp(&b.template))
    });
    out
}

fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    }
}

fn burst_for_scope(
    scope: &str,
    buckets: &BTreeMap<i64, usize>,
    first_bucket: i64,
    last_bucket: i64,
    config: &Config,
    out: &mut Vec<Burst>,
) {
    if last_bucket < first_bucket {
        return;
    }
    let span = ((last_bucket - first_bucket) / config.bucket_seconds + 1) as usize;
    if span < 4 || span > 100_000 {
        return;
    }
    let counts: Vec<f64> = (0..span)
        .map(|i| {
            let bucket = first_bucket + i as i64 * config.bucket_seconds;
            *buckets.get(&bucket).unwrap_or(&0) as f64
        })
        .collect();
    let med = median(&counts);
    let deviations: Vec<f64> = counts.iter().map(|c| (c - med).abs()).collect();
    let mad = median(&deviations);
    // Fallback scale keeps a flat baseline from flagging noise:
    // at least one event, or the square root of the median rate.
    let scale = (1.4826 * mad).max(1.0).max(med.sqrt());
    for (i, &count) in counts.iter().enumerate() {
        let count_usize = count as usize;
        let z = (count - med) / scale;
        let ratio = if med > 0.0 { count / med } else { count };
        if count_usize >= config.burst_min_count
            && z >= config.burst_z
            && count >= med * 2.0 + 2.0
        {
            out.push(Burst {
                scope: scope.to_string(),
                bucket_start: first_bucket + i as i64 * config.bucket_seconds,
                count: count_usize,
                baseline_median: med,
                z_score: z,
                ratio,
            });
        }
    }
}

/// Burst detection over fixed time buckets with a median and MAD
/// baseline, per scope: all errors, each service errors, and each
/// frequent template. A burst needs count, z score, and ratio gates
/// together so steady high volume never flags itself.
fn detect_bursts(entries: &[LogEntry], templates: &[TemplateCluster], config: &Config) -> Vec<Burst> {
    let timed: Vec<&LogEntry> = entries.iter().filter(|e| e.timestamp.is_some()).collect();
    if timed.len() < 8 {
        return Vec::new();
    }
    let bucket_of = |ts: i64| ts.div_euclid(config.bucket_seconds) * config.bucket_seconds;
    let first_bucket = bucket_of(timed.iter().filter_map(|e| e.timestamp).min().unwrap());
    let last_bucket = bucket_of(timed.iter().filter_map(|e| e.timestamp).max().unwrap());
    let mut out = Vec::new();
    let mut all_errors: BTreeMap<i64, usize> = BTreeMap::new();
    let mut by_service: BTreeMap<String, BTreeMap<i64, usize>> = BTreeMap::new();
    for entry in &timed {
        if entry.severity.is_error() {
            let bucket = bucket_of(entry.timestamp.unwrap());
            *all_errors.entry(bucket).or_default() += 1;
            *by_service.entry(entry.service.clone()).or_default().entry(bucket).or_default() += 1;
        }
    }
    burst_for_scope("all errors", &all_errors, first_bucket, last_bucket, config, &mut out);
    for (service, buckets) in &by_service {
        burst_for_scope(
            &format!("{} errors", service),
            buckets,
            first_bucket,
            last_bucket,
            config,
            &mut out,
        );
    }
    // Frequent templates get their own scope so a single repeating
    // failure stands out even when total errors stay flat.
    let frequent: BTreeSet<&str> = templates
        .iter()
        .filter(|t| t.count >= config.burst_min_count * 2)
        .take(25)
        .map(|t| t.template.as_str())
        .collect();
    if !frequent.is_empty() {
        let mut by_template: BTreeMap<String, BTreeMap<i64, usize>> = BTreeMap::new();
        for entry in &timed {
            if frequent.contains(entry.template.as_str()) {
                let bucket = bucket_of(entry.timestamp.unwrap());
                *by_template.entry(entry.template.clone()).or_default().entry(bucket).or_default() += 1;
            }
        }
        for (template, buckets) in &by_template {
            burst_for_scope(
                &format!("template: {}", template),
                buckets,
                first_bucket,
                last_bucket,
                config,
                &mut out,
            );
        }
    }
    out.sort_by(|a, b| {
        a.bucket_start.cmp(&b.bucket_start).then(b.z_score.partial_cmp(&a.z_score).unwrap())
    });
    out
}

/// Incidents merge adjacent error burst buckets into windows and add
/// fatal clusters. Each incident names its services and dominant
/// error templates inside the window.
fn build_incidents(entries: &[LogEntry], bursts: &[Burst], config: &Config) -> Vec<Incident> {
    let bucket_of = |ts: i64| ts.div_euclid(config.bucket_seconds) * config.bucket_seconds;
    let mut seed_buckets: BTreeSet<i64> = BTreeSet::new();
    for burst in bursts {
        if burst.scope == "all errors" || burst.scope.ends_with(" errors") {
            seed_buckets.insert(burst.bucket_start);
        }
    }
    // Fatal clusters seed an incident even below the burst gates.
    let mut fatal_buckets: BTreeMap<i64, usize> = BTreeMap::new();
    for entry in entries {
        if entry.severity == Severity::Fatal {
            if let Some(ts) = entry.timestamp {
                *fatal_buckets.entry(bucket_of(ts)).or_default() += 1;
            }
        }
    }
    for (bucket, count) in fatal_buckets {
        if count >= 3 {
            seed_buckets.insert(bucket);
        }
    }
    if seed_buckets.is_empty() {
        return Vec::new();
    }
    let mut windows: Vec<(i64, i64)> = Vec::new();
    for bucket in seed_buckets {
        match windows.last_mut() {
            Some((_, end)) if bucket <= *end + config.bucket_seconds => {
                *end = (*end).max(bucket + config.bucket_seconds);
            }
            _ => windows.push((bucket, bucket + config.bucket_seconds)),
        }
    }
    windows
        .into_iter()
        .map(|(start, end)| {
            let inside: Vec<&LogEntry> = entries
                .iter()
                .filter(|e| {
                    e.severity.is_error()
                        && e.timestamp.map(|ts| ts >= start && ts < end).unwrap_or(false)
                })
                .collect();
            let mut per_bucket: BTreeMap<i64, usize> = BTreeMap::new();
            let mut services = BTreeSet::new();
            let mut template_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut max_severity = Severity::Error;
            for entry in &inside {
                *per_bucket.entry(bucket_of(entry.timestamp.unwrap())).or_default() += 1;
                services.insert(entry.service.clone());
                *template_counts.entry(entry.template.clone()).or_default() += 1;
                if entry.severity > max_severity {
                    max_severity = entry.severity;
                }
            }
            let mut templates: Vec<(String, usize)> = template_counts.into_iter().collect();
            templates.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            let top_template = templates.first().map(|t| t.0.clone()).unwrap_or_default();
            let services: Vec<String> = services.into_iter().collect();
            let dominant_service = {
                let mut counts: BTreeMap<String, usize> = BTreeMap::new();
                for entry in &inside {
                    *counts.entry(entry.service.clone()).or_default() += 1;
                }
                counts.into_iter().max_by_key(|(_, c)| *c).map(|(s, _)| s)
            };
            Incident {
                start,
                end,
                peak_bucket_count: per_bucket.values().copied().max().unwrap_or(0),
                total_errors: inside.len(),
                max_severity,
                title: format!(
                    "{} error burst: {}",
                    dominant_service.unwrap_or_else(|| "unknown".to_string()),
                    top_template
                ),
                services,
                templates: templates.into_iter().take(3).map(|t| t.0).collect(),
            }
        })
        .collect()
}

/// Rank services by error burden: severity weighted errors, error
/// rate, and whether errors are rising in the second half of the
/// window. Volume alone never tops the list.
fn rank_services(entries: &[LogEntry], templates: &[TemplateCluster]) -> Vec<ServiceRank> {
    let mut by_service: BTreeMap<String, Vec<&LogEntry>> = BTreeMap::new();
    for entry in entries {
        by_service.entry(entry.service.clone()).or_default().push(entry);
    }
    let mid = match (
        entries.iter().filter_map(|e| e.timestamp).min(),
        entries.iter().filter_map(|e| e.timestamp).max(),
    ) {
        (Some(first), Some(last)) if last > first => Some((first + last) / 2),
        _ => None,
    };
    let mut ranks: Vec<ServiceRank> = by_service
        .into_iter()
        .map(|(service, items)| {
            let total = items.len();
            let errors = items.iter().filter(|e| e.severity.is_error()).count();
            let fatals = items.iter().filter(|e| e.severity == Severity::Fatal).count();
            let warnings = items.iter().filter(|e| e.severity == Severity::Warn).count();
            let error_rate = if total > 0 { errors as f64 / total as f64 } else { 0.0 };
            let weighted: f64 = items.iter().filter(|e| e.severity >= Severity::Warn).map(|e| e.severity.weight()).sum();
            let trend = match mid {
                Some(mid) => {
                    let early = items
                        .iter()
                        .filter(|e| e.severity.is_error() && e.timestamp.map(|t| t < mid).unwrap_or(false))
                        .count() as f64;
                    let late = items
                        .iter()
                        .filter(|e| e.severity.is_error() && e.timestamp.map(|t| t >= mid).unwrap_or(false))
                        .count() as f64;
                    (late - early) / (early + late + 1.0)
                }
                None => 0.0,
            };
            let score = (weighted * (0.5 + error_rate) * (1.0 + trend.max(0.0) * 0.5)).max(0.0);
            let top_template = templates
                .iter()
                .filter(|t| t.services.contains(&service) && t.error_count > 0)
                .max_by_key(|t| t.error_count)
                .map(|t| t.template.clone())
                .unwrap_or_default();
            ServiceRank {
                service,
                total,
                errors,
                fatals,
                warnings,
                error_rate,
                trend,
                score,
                top_template,
            }
        })
        .collect();
    ranks.sort_by(|a, b| {
        b.score.partial_cmp(&a.score).unwrap().then(a.service.cmp(&b.service))
    });
    ranks
}
