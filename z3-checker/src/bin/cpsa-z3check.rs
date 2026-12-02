//! Command-line front end.
//!
//!   cpsa-z3check model <file.scm> [--profile course|cpsa] [--json] [--cores]
//!
//! Exit status: 0 when there are no errors, 1 when there are, 2 on bad usage
//! or unreadable input.

use cpsa_z3_checker::{check_model, Profile};
use std::process::ExitCode;

const USAGE: &str = "usage:
  cpsa-z3check model <file.scm> [--profile course|cpsa] [--json] [--cores]";

fn read(path: &str) -> Result<String, ExitCode> {
    std::fs::read_to_string(path).map_err(|e| {
        eprintln!("cpsa-z3check: cannot read {path}: {e}");
        ExitCode::from(2)
    })
}

fn run() -> Result<ExitCode, ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |f: &str| args.iter().any(|a| a == f);
    let value = |f: &str| {
        args.iter()
            .position(|a| a == f)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let mut positional = Vec::new();
    let mut skip = false;
    for a in &args {
        if skip {
            skip = false;
        } else if a == "--profile" {
            skip = true;
        } else if !a.starts_with("--") {
            positional.push(a.as_str());
        }
    }
    let usage = || {
        eprintln!("{USAGE}");
        ExitCode::from(2)
    };
    match positional.as_slice() {
        ["model", file] => {
            let profile = match value("--profile").as_deref() {
                None | Some("course") => Profile::Course,
                Some("cpsa") => Profile::Cpsa,
                Some(_) => return Err(usage()),
            };
            let report = check_model(&read(file)?, profile);
            if flag("--json") {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print!("{}", report.render(flag("--cores")));
            }
            Ok(if report.ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        _ => Err(usage()),
    }
}

fn main() -> ExitCode {
    run().unwrap_or_else(|code| code)
}
