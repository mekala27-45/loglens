use loglens::analyze::analyze;
use loglens::model::Config;
use loglens::report::{html_report, json_report, markdown_report, text_report};
use loglens::sample::sample_logs;
use std::io::Read;
use std::process::ExitCode;

fn usage() -> &'static str {
    "loglens, application log classifier\n\nUSAGE:\n  loglens demo\n  loglens eval\n  loglens analyze <file|-> [--format text|markdown|html|json] [--out <dir>]\n                         [--bucket-seconds N] [--burst-z F] [--burst-min N]\n                         [--syslog-year YYYY] [--top N]\n\nPlain, JSON lines, and syslog can mix in one file. Secrets and\npersonal identifiers are redacted before clustering or export.\nExit codes: 0 ok, 1 eval failure, 2 refused input or bad flags.\n"
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("demo") => {
            let config = Config::default();
            match analyze(&sample_logs(), &config) {
                Ok(analysis) => {
                    print!("{}", text_report(&analysis, &config));
                    ExitCode::from(0)
                }
                Err(problems) => refuse(&problems),
            }
        }
        Some("eval") => {
            let (out, ok) = loglens::eval::run_eval();
            print!("{}", out);
            ExitCode::from(if ok { 0 } else { 1 })
        }
        Some("analyze") => run_analyze(&args[1..]),
        Some("--help" | "-h" | "help") | None => {
            print!("{}", usage());
            ExitCode::from(0)
        }
        Some(other) => {
            eprintln!("unknown command: {}\n{}", other, usage());
            ExitCode::from(2)
        }
    }
}

fn refuse(problems: &[String]) -> ExitCode {
    eprintln!("refused input, {} problem(s):", problems.len());
    for problem in problems {
        eprintln!("  - {}", problem);
    }
    ExitCode::from(2)
}

fn run_analyze(args: &[String]) -> ExitCode {
    let mut config = Config::default();
    let mut format = "text".to_string();
    let mut out_dir: Option<String> = None;
    let mut path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let take_value = |i: &mut usize| -> Option<String> {
            *i += 1;
            args.get(*i).cloned()
        };
        match arg.as_str() {
            "--format" => match take_value(&mut i) {
                Some(v) => format = v,
                None => return flag_error("--format needs a value"),
            },
            "--out" => match take_value(&mut i) {
                Some(v) => out_dir = Some(v),
                None => return flag_error("--out needs a directory"),
            },
            "--bucket-seconds" => match take_value(&mut i).and_then(|v| v.parse().ok()) {
                Some(v) => config.bucket_seconds = v,
                None => return flag_error("--bucket-seconds needs an integer"),
            },
            "--burst-z" => match take_value(&mut i).and_then(|v| v.parse().ok()) {
                Some(v) => config.burst_z = v,
                None => return flag_error("--burst-z needs a number"),
            },
            "--burst-min" => match take_value(&mut i).and_then(|v| v.parse().ok()) {
                Some(v) => config.burst_min_count = v,
                None => return flag_error("--burst-min needs an integer"),
            },
            "--syslog-year" => match take_value(&mut i).and_then(|v| v.parse().ok()) {
                Some(v) => config.syslog_year = v,
                None => return flag_error("--syslog-year needs a year"),
            },
            "--top" => match take_value(&mut i).and_then(|v| v.parse().ok()) {
                Some(v) => config.top_n = v,
                None => return flag_error("--top needs an integer"),
            },
            other if !other.starts_with("--") && path.is_none() => {
                path = Some(other.to_string());
            }
            other => return flag_error(&format!("unknown flag {}", other)),
        }
        i += 1;
    }
    let Some(path) = path else {
        return flag_error("analyze needs a file path or - for stdin");
    };
    let input = if path == "-" {
        let mut buf = String::new();
        match std::io::stdin().read_to_string(&mut buf) {
            Ok(_) => buf,
            Err(e) => return flag_error(&format!("could not read stdin: {}", e)),
        }
    } else {
        match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) => return flag_error(&format!("could not read {}: {}", path, e)),
        }
    };
    let analysis = match analyze(&input, &config) {
        Ok(analysis) => analysis,
        Err(problems) => return refuse(&problems),
    };
    if let Some(dir) = out_dir {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return flag_error(&format!("could not create {}: {}", dir, e));
        }
        let files = [
            ("report.md", markdown_report(&analysis, &config)),
            ("report.html", html_report(&analysis, &config)),
            ("report.json", json_report(&analysis, &config)),
        ];
        for (name, content) in files {
            let target = format!("{}/{}", dir.trim_end_matches('/'), name);
            if let Err(e) = std::fs::write(&target, content) {
                return flag_error(&format!("could not write {}: {}", target, e));
            }
            println!("wrote {}", target);
        }
        return ExitCode::from(0);
    }
    match format.as_str() {
        "text" => print!("{}", text_report(&analysis, &config)),
        "markdown" | "md" => print!("{}", markdown_report(&analysis, &config)),
        "html" => print!("{}", html_report(&analysis, &config)),
        "json" => print!("{}", json_report(&analysis, &config)),
        other => return flag_error(&format!("unknown format {}", other)),
    }
    ExitCode::from(0)
}

fn flag_error(message: &str) -> ExitCode {
    eprintln!("{}\n{}", message, usage());
    ExitCode::from(2)
}
