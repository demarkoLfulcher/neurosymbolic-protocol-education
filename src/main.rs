//! cpsa-tutor: a SPORE protocol in, a CPSA model, questions and answers out.
//!
//!   cpsa-tutor <spec.txt> [-o DIR] [options]

use cpsa_tutor::model::Model;
use cpsa_tutor::runner::find_cpsa;
use cpsa_tutor::session::{self, headline, Settings};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: cpsa-tutor <spec.txt> [-o DIR] [options]

Reads a protocol in SPORE's Alice-and-Bob notation and writes, to DIR
(default: out/<protocol name>):
  <name>.scm      the CPSA model, with its skeletons
  questions.txt   the protocol, the attack CPSA found, and the questions
  answers.txt     the answers, why, and where each answer key comes from
  summary.txt     the security goals, CPSA's verdict on each, and the evidence
  cpsa/           CPSA's input and output for each skeleton
  log.json        everything as data, with every language model call

options:
  -o, --out DIR       output folder
  --cpsa BIN          CPSA 4 executable (default: ~/.cabal/bin/cpsa4, else cpsa4 on PATH)
  --time-limit N      seconds per CPSA run (default 30)
  --no-llm            no language model: rules, CPSA and templates only
  --model FILE        the DeepSeek-R1-Distill-Llama-8B GGUF file
                      (default: models/DeepSeek-R1-Distill-Llama-8B-Q4_K_M.gguf here or above)
  --think N           reasoning budget for translation gaps, in tokens (default 512)
  --threads N         CPU threads for the model
  --cache DIR         cache of model answers (default .llm-cache)";

struct Args {
    positional: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

impl Args {
    fn parse() -> Args {
        let takes_value = ["-o", "--out", "--cpsa", "--time-limit", "--model", "--think", "--threads", "--cache"];
        let (mut positional, mut flags) = (Vec::new(), Vec::new());
        let mut it = std::env::args().skip(1);
        while let Some(a) = it.next() {
            if takes_value.contains(&a.as_str()) {
                flags.push((a, it.next()));
            } else if a.starts_with('-') {
                flags.push((a, None));
            } else {
                positional.push(a);
            }
        }
        Args { positional, flags }
    }
    fn has(&self, f: &str) -> bool {
        self.flags.iter().any(|(x, _)| x == f)
    }
    fn value(&self, f: &str) -> Option<&str> {
        self.flags.iter().find(|(x, _)| x == f).and_then(|(_, v)| v.as_deref())
    }
}

#[cfg(feature = "deepseek")]
fn load_model(args: &Args) -> Model {
    use cpsa_tutor::translator::llm::cache::Cached;
    use cpsa_tutor::translator::llm::deepseek::{Config, DeepSeek, DEFAULT_MODEL_FILE};
    if args.has("--no-llm") {
        return Model::none();
    }
    let path = match args.value("--model") {
        Some(m) => PathBuf::from(m),
        None => {
            // models/… in the current folder or any folder above it.
            let mut dir = std::env::current_dir().unwrap_or_default();
            loop {
                if dir.join(DEFAULT_MODEL_FILE).exists() {
                    break dir.join(DEFAULT_MODEL_FILE);
                }
                if !dir.pop() {
                    break PathBuf::from(DEFAULT_MODEL_FILE);
                }
            }
        }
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
fn load_model(args: &Args) -> Model {
    if !args.has("--no-llm") {
        eprintln!("      built without the model (feature `deepseek`); using templates");
    }
    Model::none()
}

fn run() -> Result<(), String> {
    let args = Args::parse();
    if args.has("-h") || args.has("--help") {
        println!("{USAGE}");
        return Ok(());
    }
    let [spec] = args.positional.as_slice() else {
        return Err(USAGE.to_string());
    };
    let src = std::fs::read_to_string(spec).map_err(|e| format!("cannot read {spec}: {e}"))?;
    let cpsa = find_cpsa(args.value("--cpsa"))
        .ok_or("no CPSA 4 found: install it (cabal install cpsa puts it in ~/.cabal/bin) or pass --cpsa")?;
    let stem = Path::new(spec).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "protocol".into());
    let name = cpsa_tutor::translator::protocol_name(&stem);
    let out = args.value("-o").or(args.value("--out")).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("out").join(&name));
    let time_limit = args.value("--time-limit").and_then(|v| v.parse().ok()).unwrap_or(30);

    eprintln!("$ cpsa-tutor {spec} -o {}", out.display());
    eprintln!("      cpsa: {}", cpsa.display());
    let mut model = load_model(&args);
    let set = Settings { out: out.clone(), cpsa, time_limit, name: name.clone() };
    let s = session::run(&src, &set, &mut model)?;
    eprintln!();
    println!("{}", headline(&s));
    println!();
    println!("Wrote to {}:", out.display());
    let files = [
        (format!("{name}.scm"), "the CPSA model, with its skeletons".to_string()),
        ("questions.txt".into(), format!("{} question(s)", s.questions.len())),
        ("answers.txt".into(), "their answers".into()),
        ("summary.txt".into(), "goals, verdicts and evidence".into()),
    ];
    let w = files.iter().map(|(f, _)| f.len()).max().unwrap_or(0);
    for (f, what) in files {
        println!("  {f:<w$}   {what}");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.starts_with("usage:") => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("cpsa-tutor: {e}");
            ExitCode::from(1)
        }
    }
}
