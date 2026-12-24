# Architecture

loglens is a single Rust crate with no external dependencies. The
JSON parser, timestamp conversion, redaction, template mining, and
statistics are built on the standard library so builds stay
reproducible offline and the binary runs anywhere.

## Modules

- `model` - severity, category, format, entry, configuration, and
  analysis result types. Configuration validation collects every
  problem at once.
- `timeutil` - civil date conversion both ways, ISO prefix parsing
  with offsets and fractional seconds, epoch seconds and
  milliseconds.
- `json` - a small strict JSON parser with position errors, plus
  escaping for report output.
- `parse` - plain, JSON lines, and syslog parsing, stack trace
  attachment, field extraction, and whole input refusal with every
  problem listed.
- `redact` - secret and identifier replacement. Runs before an entry
  is stored, so clustering, examples, and exports only ever see
  cleaned text. Idempotent by construction.
- `classify` - severity inference from wording and category
  classification by keyword score with deterministic tie breaking.
- `template` - template mining through wildcard masking, token
  similarity, and generalization of near identical templates.
- `analyze` - template clustering and merging, burst detection with
  a median and MAD baseline, incident window building, and service
  error ranking.
- `report` - text, Markdown, escaped HTML, and JSON reports.
- `sample` - the deterministic demo log with a planted incident.
- `eval` - labeled gates that run the same code paths as the CLI.

## Decisions

- Refuse, do not partially read. One broken JSON line refuses the
  file with all problems listed, because silently dropping lines
  skews error rates and burst baselines.
- Redact at parse time, not export time. A secret that never enters
  the entry cannot leak through a new report format later.
- Burst gates are conjunctive. Minimum count, z score against a
  median and MAD baseline, and ratio over baseline must all pass.
  Any single gate alone flags steady volume or tiny noise.
- The baseline scale has a floor. A flat baseline has zero MAD, so
  the scale falls back to at least one event or the square root of
  the median rate.
- Ranking weights burden, not volume. Severity weighted errors,
  error rate, and second half trend decide the order, so a chatty
  healthy service never outranks a failing quiet one.
- Determinism everywhere. Sorted maps, count ordered merging, and a
  seeded sample make reports byte identical across runs, which is
  what makes the eval gates exact instead of approximate.

## Tradeoffs

- Keyword categories are fast and explainable but miss novel
  wording. The alternative, a learned classifier, would need labeled
  training data and would break the offline deterministic contract.
- Token similarity merging only joins templates with equal token
  counts. Edit distance merging would join more, at the cost of
  surprising generalizations that hide distinct failures.
- Fixed buckets are simple to reason about and match how operators
  read timelines. Sliding windows would catch bursts that straddle
  bucket edges, at the cost of noisier baselines.
