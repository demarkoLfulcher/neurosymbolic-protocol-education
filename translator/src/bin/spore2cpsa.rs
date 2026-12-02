//! spore2cpsa: SPORE protocol spec → CPSA defprotocol.
//!
//!   spore2cpsa translate <spec.txt> [-o out.scm] [--report out.json] [--name NAME]
//!                        [--model FILE] [--no-llm] [--think N] [--threads N]
//!                        [--cache DIR] [--retries N]
//!   spore2cpsa parse <spec.txt>
//!
//! `parse` shows what the parser, normalizer and type rules make of a spec,
//! and which gaps would go to the model, without running it.

use spore_translator::types::Source;
use spore_translator::{parse_spec, translate, Options, Oracle, Progress};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage:
  spore2cpsa translate <spec.txt> [-o out.scm] [--report out.json] [--name NAME]
                       [--model FILE] [--no-llm] [--think N] [--threads N] [--cache DIR] [--retries N]
  spore2cpsa parse <spec.txt>";

struct Args {
    positional: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

impl Args {
    fn parse() -> Args {
        let takes_value = ["-o", "--report", "--name", "--model", "--think", "--threads", "--cache", "--retries"];
        let mut positional = Vec::new();
        let mut flags = Vec::new();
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

fn read(path: &str) -> Result<String, ExitCode> {
    std::fs::read_to_string(path).map_err(|e| {
        eprintln!("spore2cpsa: cannot read {path}: {e}");
        ExitCode::from(2)
    })
}

#[cfg(feature = "deepseek")]
/// The model file: --model, $SPORE2CPSA_MODEL, or models/… in this
/// directory or a parent.
fn model_path(args: &Args) -> std::path::PathBuf {
    if let Some(m) = args.value("--model") {
        return m.into();
    }
    if let Ok(m) = std::env::var("SPORE2CPSA_MODEL") {
        return m.into();
    }
    let file = "models/DeepSeek-R1-Distill-Llama-8B-Q4_K_M.gguf";
    let mut dir = std::env::current_dir().unwrap_or_default();
    loop {
        let p = dir.join(file);
        if p.exists() {
            return p;
        }
        if !dir.pop() {
            return file.into();
        }
    }
}

#[cfg(feature = "deepseek")]
fn load_model(args: &Args) -> Result<Box<dyn spore_translator::Llm>, String> {
    use spore_translator::llm::cache::Cached;
    use spore_translator::llm::deepseek::{Config, DeepSeek};
    let mut cfg = Config::new(model_path(args));
    if let Some(n) = args.value("--think").and_then(|v| v.parse().ok()) {
        cfg.think_budget = n;
    }
    if let Some(n) = args.value("--threads").and_then(|v| v.parse().ok()) {
        cfg.threads = n;
    }
    let cache = args.value("--cache").unwrap_or(".llm-cache").to_string();
    let path = cfg.model_path.display().to_string();
    eprintln!("      loading {path} ({} threads)", cfg.threads);
    let model = DeepSeek::load(cfg)?;
    Ok(Box::new(Cached::new(model, cache)))
}

#[cfg(not(feature = "deepseek"))]
fn load_model(_args: &Args) -> Result<Box<dyn spore_translator::Llm>, String> {
    Err("built without the `deepseek` feature".into())
}

fn stage(n: usize, name: &str, status: &str) {
    let dots = ".".repeat(22usize.saturating_sub(name.len()));
    eprintln!("[{n}/4] {name} {dots} {status}");
}

fn run() -> Result<ExitCode, ExitCode> {
    let args = Args::parse();
    let usage = || {
        eprintln!("{USAGE}");
        ExitCode::from(2)
    };
    match args.positional.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["parse", file] => {
            let spec = parse_spec(&read(file)?).map_err(|e| {
                eprintln!("{file}: {e}");
                ExitCode::from(1)
            })?;
            println!("{}\n{}", spec.title, spec.listing());
            for f in &spec.fixes {
                println!("fix   line {}: {:?}: {}", f.line, f.kind, f.detail);
            }
            let (table, gaps) = spore_translator::types::classify(&spec, &Default::default());
            for (x, e) in &table.entries {
                let src = match &e.source {
                    Source::Declared(t) => format!("declared {t}"),
                    Source::Rule(r) => format!("rule: {r}"),
                    other => format!("{other:?}"),
                };
                println!("type  {x:<12} {:<40} {src}", format!("{:?}", e.kind));
            }
            for g in &gaps {
                let opts: Vec<&str> = g.options.iter().map(|c| c.label.as_str()).collect();
                println!("gap   {}: {} [{}]", g.id, g.question, opts.join(" | "));
            }
            Ok(ExitCode::SUCCESS)
        }
        ["translate", file] => {
            let src = read(file)?;
            let stem = Path::new(file).file_stem().map(|s| s.to_string_lossy().into_owned());
            let opts = Options {
                name: args.value("--name").map(str::to_string).or(stem.map(|s| spore_translator::protocol_name(&s))),
                retries: args.value("--retries").and_then(|v| v.parse().ok()).unwrap_or(1),
                check: true,
            };
            // The model is loaded only if the rules leave gaps.
            let spec = parse_spec(&src).map_err(|e| {
                eprintln!("{file}: {e}");
                ExitCode::from(1)
            })?;
            let (_, gaps) = spore_translator::types::classify(&spec, &Default::default());
            let mut model = None;
            if !gaps.is_empty() && !args.has("--no-llm") {
                match load_model(&args) {
                    Ok(m) => model = Some(m),
                    Err(e) => eprintln!("      no model ({e}); gaps get their default answers"),
                }
            }
            let oracle: Option<&mut dyn Oracle> = model.as_mut().map(|m| m as &mut dyn Oracle);
            let mut show = |p: Progress| match p {
                Progress::Parsed { steps, fixes } => stage(1, "parse + normalize", &format!("ok   {steps} messages, {fixes} repair(s)")),
                Progress::Classified { identifiers, gaps } => stage(2, "type rules", &format!("ok   {identifiers} identifiers, {gaps} gap(s)")),
                Progress::Asking { gap, .. } => eprint!("      {gap} ... "),
                Progress::Answered { answer, source, seconds, cached, attempts, .. } => {
                    let by = match source {
                        Source::Llm if cached => "model, cached".to_string(),
                        Source::Llm => format!("model, {seconds:.0} s, {attempts} attempt(s)"),
                        _ => "default".to_string(),
                    };
                    eprintln!("{answer}   ({by})");
                }
                Progress::Projected { roles, opaque } => stage(3, "project roles", &format!("ok   {roles} roles, {opaque} opaque field(s)")),
                Progress::Checked { status, errors } => {
                    stage(4, "Z3 check", &if errors == 0 { status } else { format!("{status}, {errors} error(s)") })
                }
            };
            let t = translate(&src, &opts, oracle, &mut show).map_err(|e| {
                eprintln!("{file}: {e}");
                ExitCode::from(1)
            })?;
            for w in &t.report.warnings {
                eprintln!("warning: {w}");
            }
            if let Some(z) = &t.report.z3 {
                for e in &z.errors {
                    eprintln!("{e}");
                }
            }
            match args.value("-o") {
                Some(out) => {
                    std::fs::write(out, &t.cpsa).map_err(|e| {
                        eprintln!("spore2cpsa: cannot write {out}: {e}");
                        ExitCode::from(2)
                    })?;
                    eprintln!("wrote {out}");
                }
                None => print!("{}", t.cpsa),
            }
            if let Some(path) = args.value("--report") {
                std::fs::write(path, serde_json::to_string_pretty(&t.report).unwrap()).map_err(|e| {
                    eprintln!("spore2cpsa: cannot write {path}: {e}");
                    ExitCode::from(2)
                })?;
                eprintln!("wrote {path}");
            }
            let ok = t.report.z3.as_ref().is_none_or(|z| z.errors.is_empty());
            Ok(if ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        _ => Err(usage()),
    }
}

fn main() -> ExitCode {
    run().unwrap_or_else(|c| c)
}
