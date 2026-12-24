# loglens

Application log classifier in Rust with zero external crates. It reads
plain text, JSON lines, and syslog in one file, redacts secrets before
anything is stored, mines message templates, detects error bursts
against a robust baseline, ranks services by error burden, and builds
an incident timeline.

Live demo: https://mekala27-45.github.io/loglens/

## Why

During an incident the first questions are always the same. What
changed, which service is actually failing, what is the repeating
error, and when did it start. Raw logs answer none of that quickly,
and pasting them into a ticket leaks tokens and personal data.
loglens turns a log file into that short answer, offline, with the
secrets already removed.

## Run it

```bash
cargo run -- demo
cargo run -- eval
cargo run -- analyze examples/app.log
cargo run -- analyze examples/app.log --format markdown
cargo run -- analyze app.log --out reports
cat app.log | cargo run -- analyze - --format json
```

Flags: `--bucket-seconds`, `--burst-z`, `--burst-min`,
`--syslog-year`, `--top`. Exit codes: 0 ok, 1 eval failure,
2 refused input or bad flags.

## What it does

- Parsing. Plain lines with optional timestamp, level, and service in
  the common orders; JSON lines with field aliases (`ts`, `time`,
  `@timestamp`, `level`, `severity`, `logger`, `msg`, `message`) and
  numeric levels in pino style; syslog in classic BSD form and
  RFC 5424, with severity from the priority value. Formats can mix in
  one file. Stack trace lines attach to the entry above them.
- Severity. Explicit level first, then syslog priority or numeric
  level, then wording inference, so a bare `database connection
  refused` still lands as ERROR and `fatal` wording never lands as
  ERROR.
- Category. Each entry is classified as database, network, auth,
  payment, cache, queue, http, resource, deployment, or application
  by keyword score.
- Redaction. Passwords, tokens, bearer credentials, emails, card
  numbers that pass the checksum, phone and id shapes, IP addresses,
  UUIDs, and long secret shapes are replaced before clustering or
  export. Redaction is idempotent and the count is reported.
- Template mining. Numbers, durations, identifiers, paths, quoted
  strings, and key values become wildcards, so the same event with
  different variables clusters together. Near identical templates
  merge through token similarity into a generalized template.
- Burst detection. Fixed time buckets with a median and MAD baseline,
  scoped to all errors, each service, and frequent templates. A burst
  needs a minimum count, a z score, and a ratio over baseline
  together, so steady high volume never flags itself.
- Service ranking. Severity weighted errors, error rate, and whether
  errors rise in the second half of the window. Volume alone never
  tops the list.
- Incident timeline. Adjacent error burst buckets merge into windows,
  fatal clusters seed their own incident, and each incident names its
  dominant service and error templates.
- Reports. Text, Markdown, escaped HTML with no scripts, and JSON.
  Output is deterministic: the same input produces the same report.

## Refusals

Broken JSON lines, JSON objects with no message field, binary
content, empty input, oversized lines, and invalid configuration
refuse the whole input with every problem listed. A partial read
would skew error rates, so there is no partial mode.

## Demo data

`cargo run -- demo` analyzes a deterministic one hour sample across
api, billing, worker, cache, and auth in mixed formats: 710 entries,
94 errors, 3 fatal, 12 templates, one incident from 10:30 to 10:33
with 65 errors and a peak of 23 per minute bucket, billing ranked
first, 8 redactions, 2 stack lines attached.

## Verification

- `cargo test`: 10 tests, 9 integration plus 1 property test over 40
  seeded random log files checking count invariants, determinism,
  redaction idempotence, and template idempotence.
- `cargo run -- eval`: 17 of 17 labeled gates, including exact parse
  results for all three formats, category labels, redaction
  completeness, template mining and merging, the planted burst
  window, service ranking, incident timeline, secret free exports,
  stack attachment, refusals, and steady volume producing no burst.

## Limits

- Keyword classification is a triage aid, not a root cause engine.
  Unknown wording lands in application.
- Burst detection needs timestamps and a few buckets of history.
  Lines without timestamps still parse, classify, and cluster.
- Template merging is token based. Messages that reorder words stay
  in separate clusters.
- Redaction covers common secret and identifier shapes. It is a
  safety net before sharing, not a compliance guarantee.

## Roadmap

- Trace id correlation across services inside an incident window.
- Baseline comparison between two windows, before and after a deploy.
- Follow mode with a rolling bucket window for live tailing.
- Per template latency percentiles from duration fields.

## License

MIT
