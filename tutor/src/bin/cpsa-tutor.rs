//! cpsa-tutor: a study assistant for protocol analysis with CPSA.
//!
//!   cpsa-tutor explain <spec.txt> [--out DIR] [options]
//!   cpsa-tutor check <model.scm> --against <spec.txt> [options]
//!
//! Options: --cpsa BIN, --time-limit SECONDS (per skeleton, default 30),
//! --no-llm, --model FILE, --think N, --threads N, --cache DIR.

use cpsa_tutor::check::check;
use cpsa_tutor::model::Model;
use cpsa_tutor::runner::find_cpsa;
use cpsa_tutor::session::{explain_spec, headline, Settings};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage:
  cpsa-tutor explain <spec.txt> [--out DIR]
  cpsa-tutor check <model.scm> --against <spec.txt>
options:
  --cpsa BIN          CPSA executable (default: $CPSA_BIN, or cpsa4/cpsa on PATH)
  --time-limit N      seconds per CPSA run (default 30)
  --no-llm            no language model: rules, CPSA and templates only
  --model FILE        DeepSeek-R1-Distill-Llama-8B GGUF (default: models/…gguf here or above)
  --think N           reasoning budget in tokens (default 512)
  --threads N         CPU threads for the model
  --cache DIR         model answer cache (default .llm-cache)";

struct Args {
    positional: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

impl Args {
    fn parse() -> Args {
        let takes_value = ["--out", "--against", "--cpsa", "--time-limit", "--model", "--think", "--threads", "--cache"];
        let (mut positional, mut flags) = (Vec::new(), Vec::new());
        let mut it = std::env::args().skip(1);
        while let Some(a) = it.next() {
            if takes_value.contains(&a.as_str()) {
                flags.push((a, it.next()));
            } else if a.starts_with("--") {
                flags.push((a, None));
            } else {
                positional.push(a);
            }
        }
        Args { positional, flags }
    }
    #[allow(dead_code)]
    fn has(&self, f: &str) -> bool {
        self.flags.iter().any(|(x, _)| x == f)
    }
    fn value(&self, f: &str) -> Option<&str> {
        self.flags.iter().find(|(x, _)| x == f).and_then(|(_, v)| v.as_deref())
    }
}

#[cfg(feature = "deepseek")]
fn load_model(args: &Args) -> Model {
    use spore_translator::llm::cache::Cached;
    use spore_translator::llm::deepseek::{Config, DeepSeek};
    if args.has("--no-llm") {
        return Model::none();
    }
    let path = match args.value("--model") {
        Some(m) => PathBuf::from(m),
        None => std::env::var("SPORE2CPSA_MODEL").map(PathBuf::from).unwrap_or_else(|_| {
            let file = "models/DeepSeek-R1-Distill-Llama-8B-Q4_K_M.gguf";
            let mut dir = std::env::current_dir().unwrap_or_default();
            loop {
                if dir.join(file).exists() {
                    return dir.join(file);
                }
                if !dir.pop() {
                    return file.into();
                }
            }
        }),
    };
    let mut cfg = Config::new(path);
    if let Some(n) = args.value("--think").and_then(|v| v.parse().ok()) {
        cfg.think_budget = n;
    }
    if let Some(n) = args.value("--threads").and_then(|v| v.parse().ok()) {
        cfg.threads = n;
    }
    eprintln!("      model: {} ({} threads)", cfg.model_path.display(), cfg.threads);
    match DeepSeek::load(cfg) {
        Ok(m) => Model {
            llm: Some(Box::new(Cached::new(m, args.value("--cache").unwrap_or(".llm-cache")))),
            calls: vec![],
            verbose: true,
        },
        Err(e) => {
            eprintln!("      no model ({e}); using templates");
            Model::none()
        }
    }
}

#[cfg(not(feature = "deepseek"))]
fn load_model(_: &Args) -> Model {
    Model::none()
}

fn read(path: &str) -> Result<String, ExitCode> {
    std::fs::read_to_string(path).map_err(|e| {
        eprintln!("cpsa-tutor: cannot read {path}: {e}");
        ExitCode::from(2)
    })
}

fn stem(path: &str) -> String {
    let s = Path::new(path).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "protocol".into());
    spore_translator::protocol_name(&s)
}

fn run() -> Result<ExitCode, ExitCode> {
    let args = Args::parse();
    let usage = || {
        eprintln!("{USAGE}");
        ExitCode::from(2)
    };
    let cpsa = find_cpsa(args.value("--cpsa")).ok_or_else(|| {
        eprintln!("cpsa-tutor: no CPSA executable found; pass --cpsa or set CPSA_BIN");
        ExitCode::from(2)
    })?;
    let time_limit = args.value("--time-limit").and_then(|v| v.parse().ok()).unwrap_or(30);
    match args.positional.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["explain", spec] => {
            let src = read(spec)?;
            let name = stem(spec);
            let out = args.value("--out").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("study").join(&name));
            eprintln!("$ cpsa-tutor explain {spec} --out {}", out.display());
            let mut model = load_model(&args);
            let set = Settings { out: out.clone(), cpsa, time_limit, name };
            match explain_spec(&src, &set, &mut model) {
                Ok(session) => {
                    eprintln!();
                    println!("{}", headline(&session));
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("cpsa-tutor: {e}");
                    Ok(ExitCode::from(1))
                }
            }
        }
        ["check", model_file] => {
            let Some(spec) = args.value("--against") else { return Err(usage()) };
            let student = read(model_file)?;
            let src = read(spec)?;
            let name = stem(spec);
            let dir = std::env::temp_dir().join(format!("cpsa-tutor-check-{}", std::process::id()));
            let mut model = load_model(&args);
            let r = check(&student, &src, &name, &cpsa, &dir, time_limit, &mut model).map_err(|e| {
                eprintln!("cpsa-tutor: {e}");
                ExitCode::from(1)
            })?;
            if !r.z3_errors.is_empty() {
                println!("Z3: unsat. {} error(s) in {model_file}:", r.z3_errors.len());
                for e in &r.z3_errors {
                    println!("{e}");
                }
                return Ok(ExitCode::from(1));
            }
            println!("Z3: sat.");
            for w in &r.z3_warnings {
                println!("{w}");
            }
            for (s, rf) in &r.role_map {
                if s != rf {
                    println!("Your role {s} is read as the reference role {rf}.");
                }
            }
            for u in &r.unmatched_roles {
                println!("Your role {u} matches no role of the reference model.");
            }
            println!("\nCPSA, same skeletons for both models:");
            for c in &r.comparisons {
                let mark = if c.reference == c.student { "same" } else { "DIFFERENT" };
                println!("  {:<4} {:<9} reference {:<12} yours {:<12} {}", c.goal, mark, c.reference.word(), c.student.word(), c.statement);
            }
            if r.ok() {
                println!("\nYour model gives the same verdicts as the reference.");
                Ok(ExitCode::SUCCESS)
            } else {
                println!("\nYour model's verdicts differ from the reference; look at the goals marked DIFFERENT.");
                Ok(ExitCode::from(1))
            }
        }
        _ => Err(usage()),
    }
}

fn main() -> ExitCode {
    run().unwrap_or_else(|c| c)
}
